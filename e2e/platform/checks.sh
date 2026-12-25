# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Pure functions of the platform run (run.sh, check.sh): the plan of a run, the refusals
# of `up`, the address file and the verdicts on what the probes of `check` saw. No
# function here talks to Docker, so selftest.sh proves each one with fixed inputs and
# against a planted bug (checks-buggy.sh). POSIX sh only.
#
# Sourced after e2e/harness/checks.sh and e2e/flows/f01_create_identity/parse.sh, whose
# functions it uses (ck_*, f01_prefix_ok, f01_packets_to, f01_subnet).
#
# Convention of the harness: `pf_*` and `ck_*` return 0 = holds / allowed, 1 = refused;
# the reason of a refusal is on stderr. Empty or malformed input never passes.

# The values of the relay (e2e/README.md, "Platform run"). Each is the one place of its value:
# run.sh hands them to compose.yml and to the relay, the checks read them.
# Connections per listener: two apps hold at most 14 at one node, and 2 more. 16 is also the share of one source
# prefix at the node, so the relay lets nothing through that a node would refuse.
export PLATFORM_CAP=16
export PLATFORM_BACKLOG=4
export PLATFORM_IDLE_SECS=120         # longest quiet interval of a live connection, 60 s, + 60 s
export PLATFORM_RUN_SECS=28800        # the relay stops by itself after 8 hours
export PLATFORM_RELAY_PIDS=128        # (4 nodes + the sink) x cap 16 + 5 listeners + about 14 others
export PLATFORM_RELAY_MEM=128m
export PLATFORM_RELAY_MEM_BYTES=134217728  # the same 128m, as `docker inspect` reports it
export PLATFORM_SINK_PIDS=32          # one process per held connection: the cap, the next one and the listener
export PLATFORM_SINK_MEM=32m
export PLATFORM_MAX_IDENTITIES=16     # per node: Register stays within the per-source limits (e2e/README.md)
export PLATFORM_SERVED_NETWORKS=7075626c6963   # "public", as the flows write it
# The fixed subnets of the run (override with PLATFORM_INT_SUBNET and PLATFORM_EDGE_SUBNET). The edge
# network has the Docker gateway on its first address; the relay and the rehearsal client hold
# static addresses in it, a second one is the address of the refused twin.
export PLATFORM_INT_SUBNET_DEFAULT=10.231.78.0/24
export PLATFORM_EDGE_SUBNET_DEFAULT=10.231.79.0/24
export PLATFORM_RELAY_EDGE_OFFSET=2
export PLATFORM_CLIENT_EDGE_OFFSET=3
export PLATFORM_OTHER_EDGE_OFFSET=4
export PLATFORM_SPAWN_CAP=8           # containers of one run
export PLATFORM_MAX_NODES=4
export PLATFORM_DEFAULT_NODES=2
export PLATFORM_NODE_PORT=4001
export PLATFORM_PORT_BASE_DEFAULT=47401
export PLATFORM_SINK_OFFSET=4         # the rehearsal sink listener is published nowhere: port base + 4

# The image label of the build inputs: the key of F01_LABEL_KEY (selftest.sh compares the two).
export PLATFORM_LABEL_KEY=dev.pigeon.e2e.inputs-sha256

# ----------------------------------------------------------------- addresses ----

# pf_ipv4_ok <text>: a dotted quad, four decimal octets of 0 to 255 without leading zeros.
pf_ipv4_ok() {
  printf '%s\n' "${1:-}" | awk '
    NR > 1 { bad = 1 }
    {
      if (split($0, o, ".") != 4) bad = 1
      for (i = 1; i <= 4; i++) {
        if (o[i] !~ /^(0|[1-9][0-9]*)$/ || length(o[i]) > 3 || o[i] + 0 > 255) bad = 1
      }
      seen = 1
    }
    END { exit !(seen && !bad) }'
}

# pf_unicast_ok <text>: pf_ipv4_ok, and not 0.x.x.x, not loopback, not multicast or above.
pf_unicast_ok() {
  pf_ipv4_ok "${1:-}" || return 1
  pf_first=${1%%.*}
  [ "$pf_first" -ge 1 ] && [ "$pf_first" -le 223 ] && [ "$pf_first" -ne 127 ]
}

# pf_cidr_ok <text>: `a.b.c.d/n` with a valid address and n from 1 to 32.
pf_cidr_ok() {
  case "${1:-}" in
    */*/*|*/) return 1 ;;
    */*) ;;
    *) return 1 ;;
  esac
  pf_ipv4_ok "${1%/*}" || return 1
  case "${1#*/}" in ""|*[!0-9]*) return 1 ;; esac
  [ "${1#*/}" -ge 1 ] && [ "${1#*/}" -le 32 ]
}

# pf_in_cidr <address> <cidr>: the address lies inside the subnet. A malformed argument is a refusal.
pf_in_cidr() {
  pf_ipv4_ok "${1:-}" || return 1
  pf_cidr_ok "${2:-}" || return 1
  awk -v ip="$1" -v cidr="$2" '
    function num(s,  o) { split(s, o, "."); return ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4] }
    BEGIN {
      split(cidr, c, "/")
      size = 2 ^ (32 - c[2])
      exit !(int(num(ip) / size) == int(num(c[1]) / size))
    }'
}

# pf_gateway <cidr>: the address Docker gives the gateway of a subnet, the first one after the network address.
pf_gateway() {
  pf_nth "${1:-}" 1
}

# pf_nth <cidr> <n>: the n-th address after the network address of an IPv4 subnet (n = 1 is the gateway).
pf_nth() {
  pf_cidr_ok "${1:-}" || return 1
  case "${2:-}" in ""|*[!0-9]*) return 1 ;; esac
  awk -v cidr="$1" -v k="$2" '
    BEGIN {
      split(cidr, c, "/"); split(c[1], o, ".")
      size = 2 ^ (32 - c[2])
      if (k + 0 >= size - 1) exit 1
      n = ((o[1] * 256 + o[2]) * 256 + o[3]) * 256 + o[4]
      n = int(n / size) * size + k
      printf "%d.%d.%d.%d\n", int(n / 16777216) % 256, int(n / 65536) % 256, int(n / 256) % 256, n % 256
    }'
}

# pf_cidr_overlap <cidr> <cidr>: the two subnets share an address (one holds the other's network address).
pf_cidr_overlap() {
  pf_cidr_ok "${1:-}" || return 1
  pf_cidr_ok "${2:-}" || return 1
  pf_in_cidr "${1%/*}" "$2" || pf_in_cidr "${2%/*}" "$1"
}

# pf_in_list <item> <list, one per line>: the item is exactly one line of the list.
pf_in_list() {
  [ -n "${1:-}" ] || return 1
  grep -x -F -q -- "$1" <<EOF
${2:-}
EOF
}

# pf_host_addrs <`ip -o -4 addr show` text>: the IPv4 addresses of the host interfaces, one per line.
# No `inet` line, or an address that is not a dotted quad, is an error: nothing was proven.
pf_host_addrs() {
  pf_out=$(printf '%s\n' "${1:-}" | awk '
    { for (i = 1; i < NF; i++) if ($i == "inet") { split($(i + 1), a, "/"); print a[1]; n++ } }
    END { exit !n }') || { echo "pf_host_addrs: no inet line in the interface listing" >&2; return 1; }
  while IFS= read -r pf_a; do
    pf_ipv4_ok "$pf_a" || { echo "pf_host_addrs: '$pf_a' is not an IPv4 address" >&2; return 1; }
  done <<EOF
$pf_out
EOF
  printf '%s\n' "$pf_out"
}

# pf_docker_subnets <text>: the IPv4 subnets of `docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{"\n"}}{{end}}'`,
# one per line. A blank line is skipped, an IPv6 subnet is skipped (a client has an IPv4 address),
# anything else that is not `a.b.c.d/n` is an error.
pf_docker_subnets() {
  pf_out=""
  while IFS= read -r pf_s; do
    case "$pf_s" in
      "") continue ;;
      *:*) continue ;;
    esac
    pf_cidr_ok "$pf_s" || { echo "pf_docker_subnets: '$pf_s' is not an IPv4 subnet" >&2; return 1; }
    pf_out="$pf_out$pf_s
"
  done <<EOF
${1:-}
EOF
  printf '%s' "$pf_out"
}

# -------------------------------------------------------------------- plan ----

# pf_container_count <nodes> <mode>: the containers of a run at its peak: the nodes, the relay and
# the capture, and in the Linux rehearsal the client and the Secret Service sidecar.
pf_container_count() {
  case "${2:-}" in
    hardware) echo $((${1:-0} + 2)) ;;
    rehearsal) echo $((${1:-0} + 4)) ;;
    *) return 1 ;;
  esac
}

# pf_plan_ok <nodes> <mode>: 1..PLATFORM_MAX_NODES nodes, a known mode, and the containers of the
# run within the spawn cap.
pf_plan_ok() {
  case "${1:-}" in ""|*[!0-9]*) echo "refused: --nodes '${1:-}' is not a number" >&2; return 1 ;; esac
  if [ "$1" -lt 1 ] || [ "$1" -gt "$PLATFORM_MAX_NODES" ]; then
    echo "refused: --nodes $1 is outside 1..$PLATFORM_MAX_NODES" >&2; return 1
  fi
  pf_count=$(pf_container_count "$1" "${2:-}") || { echo "refused: --mode '${2:-}' is neither hardware nor rehearsal" >&2; return 1; }
  if [ "$pf_count" -gt "$PLATFORM_SPAWN_CAP" ]; then
    echo "refused: $pf_count containers (nodes + relay + capture, rehearsal also client and sidecar) exceed the spawn cap of $PLATFORM_SPAWN_CAP" >&2; return 1
  fi
}

# pf_n6b_plan_ok <nodes> <mode>: the idle check adds the sink container to the peak of a rehearsal, and
# runs only in it.
pf_n6b_plan_ok() {
  [ "${2:-}" = rehearsal ] || return 1
  pf_count=$(pf_container_count "${1:-0}" rehearsal) || return 1
  [ $((pf_count + 1)) -le "$PLATFORM_SPAWN_CAP" ]
}

# pf_port_base_ok <base> <nodes>: unprivileged ports for the nodes and the sink listener, none above 65535.
pf_port_base_ok() {
  case "${1:-}" in ""|*[!0-9]*) echo "refused: --port-base '${1:-}' is not a number" >&2; return 1 ;; esac
  if [ "$1" -lt 1024 ] || [ $(($1 + PLATFORM_SINK_OFFSET)) -gt 65535 ]; then
    echo "refused: --port-base $1 is outside 1024..$((65535 - PLATFORM_SINK_OFFSET))" >&2; return 1
  fi
}

# pf_ports <base> <nodes>: the published ports, one per node, one per line.
pf_ports() {
  pf_i=0
  while [ "$pf_i" -lt "${2:-0}" ]; do echo $((${1:-0} + pf_i)); pf_i=$((pf_i + 1)); done
}

# pf_listeners <base> <nodes> <mode>: the RELAY_LISTENERS of the relay, `<port>=<host>:<port>` for each
# node and, in the rehearsal, one for the sink of the cap and idle checks.
pf_listeners() {
  pf_out=""
  pf_i=0
  while [ "$pf_i" -lt "${2:-0}" ]; do
    pf_out="$pf_out $((${1:-0} + pf_i))=node$((pf_i + 1)):$PLATFORM_NODE_PORT"
    pf_i=$((pf_i + 1))
  done
  if [ "${3:-}" = rehearsal ]; then pf_out="$pf_out $((${1:-0} + PLATFORM_SINK_OFFSET))=sink:$PLATFORM_NODE_PORT"; fi
  printf '%s\n' "${pf_out# }"
}

# pf_ports_override <bind> <base> <nodes>: the compose override that publishes the node ports of the
# relay: `<bind>:<port>:<port>/tcp` each, never an address-less form, never UDP.
pf_ports_override() {
  pf_unicast_ok "${1:-}" || return 1
  printf 'services:\n  relay:\n    ports:\n'
  for pf_p in $(pf_ports "${2:-}" "${3:-}"); do printf '      - "%s:%s:%s/tcp"\n' "$1" "$pf_p" "$pf_p"; done
}

# ---------------------------------------------------------------- refusals ----

# pf_up_refusal <prefix> <nodes> <mode> <bind> <client> <port-base>: what `up` refuses before it asks
# Docker anything: a prefix that is not a run prefix, a bad plan, a missing, wildcard or non-unicast
# bind or client address, a port base out of range. Exit 0 = nothing to refuse.
pf_up_refusal() {
  f01_prefix_ok "${1:-}" || return 1
  pf_plan_ok "${2:-}" "${3:-}" || return 1
  pf_port_base_ok "${6:-}" "$2" || return 1
  case "${4:-}" in
    "") echo "refused: --lan-ip is missing" >&2; return 1 ;;
    0.0.0.0) echo "refused: --lan-ip 0.0.0.0 would publish the ports on every interface" >&2; return 1 ;;
  esac
  pf_unicast_ok "$4" || { echo "refused: --lan-ip '$4' is not a unicast IPv4 address" >&2; return 1; }
  case "${5:-}" in
    "") echo "refused: --client-ip is missing: a relay without an allowed client would admit nobody or everybody" >&2; return 1 ;;
    0.0.0.0) echo "refused: --client-ip 0.0.0.0 is not one client" >&2; return 1 ;;
  esac
  pf_unicast_ok "$5" || { echo "refused: --client-ip '$5' is not a unicast IPv4 address" >&2; return 1; }
}

# pf_bind_host_ok <bind> <host addresses>: the bind address is on a host interface.
pf_bind_host_ok() {
  pf_in_list "${1:-}" "${2:-}" || { echo "refused: --lan-ip '${1:-}' is not an address of a host interface" >&2; return 1; }
}

# pf_client_host_refusal <mode> <client> <host addresses> <docker subnets> <edge subnet> <relay edge address> <client edge address>:
# what `up` refuses once it knows the host. Hardware: the client is no address of a Docker network (the
# gateway would admit every container) nor of a host interface (it would admit the host's own
# processes). Rehearsal: the client is the static client address of the fixed edge subnet and
# nothing else; the gateway, the relay's own address and an address outside the subnet are named.
pf_client_host_refusal() {
  case "${1:-}" in
    hardware)
      if pf_in_list "${2:-}" "${3:-}"; then echo "refused: --client-ip '$2' is an address of a host interface: it would admit the host's own processes" >&2; return 1; fi
      for pf_net in ${4:-}; do
        if pf_in_cidr "$2" "$pf_net"; then echo "refused: --client-ip '$2' lies inside the Docker network $pf_net: it would admit containers" >&2; return 1; fi
      done ;;
    rehearsal)
      pf_in_cidr "${2:-}" "${5:-}" || { echo "refused: --client-ip '${2:-}' is outside the fixed edge subnet ${5:-}" >&2; return 1; }
      if [ "$2" = "$(pf_gateway "$5")" ]; then echo "refused: --client-ip '$2' is the edge gateway: it would admit every container" >&2; return 1; fi
      if [ "$2" = "${6:-}" ]; then echo "refused: --client-ip '$2' is the relay's own address" >&2; return 1; fi
      if [ "$2" != "${7:-}" ]; then echo "refused: --client-ip '$2' is not the static client address '${7:-}' of the rehearsal" >&2; return 1; fi ;;
    *) echo "refused: --mode '${1:-}' is neither hardware nor rehearsal" >&2; return 1 ;;
  esac
}

# --------------------------------------------------------------- address file ----

# pf_peer_id_ok <text>: the peer id of an Ed25519 key: `12D3KooW` and 44 base58 characters (52 in all).
pf_peer_id_ok() {
  case "${1:-}" in
    12D3KooW*) ;;
    *) return 1 ;;
  esac
  [ "${#1}" -eq 52 ] || return 1
  case "${1#12D3KooW}" in
    *[!123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]*) return 1 ;;
  esac
}

# pf_peer_id_from_logs <stdout of a node>: the peer id of the node. Every line is `LISTEN <multiaddr>` with
# a `/p2p/<id>` suffix, and every line names the same valid id; anything else is an error.
pf_peer_id_from_logs() {
  pf_ids=$(printf '%s\n' "${1:-}" | awk '
    { sub(/\r$/, "") }
    $1 == "LISTEN" && NF == 2 && split($2, p, "/p2p/") == 2 { print p[2]; n++; next }
    { bad = 1 }
    END { if (n == 0) exit 1; exit bad + 0 }') || { echo "pf_peer_id_from_logs: the node stdout is empty or holds a line that is not LISTEN <address>/p2p/<id>" >&2; return 1; }
  pf_uniq=$(printf '%s\n' "$pf_ids" | sort -u)
  case "$pf_uniq" in
    *"
"*) echo "pf_peer_id_from_logs: the LISTEN lines name more than one peer id" >&2; return 1 ;;
  esac
  pf_peer_id_ok "$pf_uniq" || { echo "pf_peer_id_from_logs: '$pf_uniq' is not a peer id" >&2; return 1; }
  printf '%s\n' "$pf_uniq"
}

# pf_wrong_peer_id <peer id>: a valid peer id that differs from it in its last character.
pf_wrong_peer_id() {
  pf_peer_id_ok "${1:-}" || return 1
  case "$1" in
    *a) printf '%sb\n' "${1%a}" ;;
    *) printf '%sa\n' "${1%?}" ;;
  esac
}

# pf_address_line <bind> <port> <peer id>: the line of the node address file, `/ip4/<bind>/tcp/<port>/p2p/<id>`.
pf_address_line() {
  pf_unicast_ok "${1:-}" || return 1
  case "${2:-}" in ""|*[!0-9]*) return 1 ;; esac
  pf_peer_id_ok "${3:-}" || return 1
  printf '/ip4/%s/tcp/%s/p2p/%s\n' "$1" "$2" "$3"
}

# pf_address_file_ok <text> <bind> <port base> <nodes>: one line per node, in order, each exactly the
# line form for its port and a valid peer id, the ids pairwise different, no other line.
pf_address_file_ok() {
  pf_i=0
  pf_seen=""
  pf_text=${1:-}
  while [ "$pf_i" -lt "${4:-0}" ]; do
    pf_line=${pf_text%%
*}
    case "$pf_text" in
      *"
"*) pf_text=${pf_text#*
} ;;
      *) pf_text="" ;;
    esac
    pf_id=${pf_line##*/p2p/}
    [ "$pf_line" = "$(pf_address_line "${2:-}" $((${3:-0} + pf_i)) "$pf_id")" ] || return 1
    case " $pf_seen " in *" $pf_id "*) return 1 ;; esac
    pf_seen="$pf_seen $pf_id"
    pf_i=$((pf_i + 1))
  done
  [ "$pf_i" -gt 0 ] && [ -z "$pf_text" ]
}

# ------------------------------------------------------------------ leftovers ----

# pf_leftovers <names, one per line> <prefix>: the names of the run: the prefix itself, or the prefix and a
# hyphen or an underscore (Docker Compose names a volume `<project>_<name>`). `pigeon-run` does not
# match `pigeon-run2-node1`. An empty prefix matches nothing.
pf_leftovers() {
  [ -n "${2:-}" ] || return 0
  printf '%s\n' "${1:-}" | awk -v prefix="$2" '
    $0 == prefix || index($0, prefix "-") == 1 || index($0, prefix "_") == 1 { print }'
}

# ck_dockerfile_pinned <Dockerfile text>: every FROM names its image by digest (`@sha256:` and 64 hex digits),
# and every package of every `apk add` (a command ends at `&&`, `||`, `;` or `|`) carries an exact version
# (`name=version-rN`). At least one of each, or nothing was read.
ck_dockerfile_pinned() {
  printf '%s\n' "${1:-}" | awk '
    function check(cmd,   n, w, i, j) {
      if (cmd ~ /^[ \t]*FROM[ \t]/) {
        froms++
        if (cmd !~ /@sha256:[0-9a-f]+/) bad = 1
        else { d = cmd; sub(/^.*@sha256:/, "", d); sub(/[^0-9a-f].*$/, "", d); if (length(d) != 64) bad = 1 }
      }
      n = split(cmd, w, " ")
      for (i = 1; i < n; i++) {
        if (w[i] != "apk" || w[i + 1] != "add") continue
        adds++
        for (j = i + 2; j <= n; j++) {
          if (w[j] ~ /^[&|;]+$/) break
          if (w[j] ~ /^-/) continue
          if (w[j] !~ /^[a-z0-9][a-z0-9._+-]*=[0-9][0-9A-Za-z._+-]*-r[0-9]+$/) bad = 1
        }
      }
    }
    /^[ \t]*#/ && buf == "" { next }
    {
      line = $0
      if (line ~ /\\[ \t]*$/) { sub(/\\[ \t]*$/, "", line); buf = buf " " line; next }
      check(buf " " line); buf = ""
    }
    END { if (buf != "") check(buf); exit !(froms > 0 && adds > 0 && !bad) }'
}
