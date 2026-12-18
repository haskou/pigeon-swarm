# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Planted bugs of checks.sh and verdicts.sh, sourced ONLY by selftest.sh. `plant_bug <group>` replaces the function (or, for the
# `up_wiring_*` groups, the copy of run.sh) of that group with a careless version: a looser pattern, a missing
# case, a count instead of the names. `selftest.sh --control` plants them one at a time and requires the cases of
# the group to fail. POSIX sh only.

# Exported because selftest.sh, which sources this file, reads it.
export PLANTED="pf_ipv4_ok pf_unicast_ok pf_cidr_ok pf_in_cidr pf_nth pf_gateway pf_cidr_overlap pf_in_list pf_host_addrs \
pf_docker_subnets pf_container_count pf_plan_ok pf_n6b_plan_ok pf_port_base_ok pf_ports pf_listeners pf_ports_override \
pf_up_refusal pf_bind_host_ok pf_client_host_refusal pf_leftovers pf_peer_id_ok pf_peer_id_from_logs pf_wrong_peer_id \
pf_address_line pf_address_file_ok ck_dockerfile_pinned pf_dial_fields ck_dial_refused_by_range ck_dial_no_listener \
ck_dial_not_connected pf_refusals_from pf_upstream_opens ck_refusal_seen pf_listener_rows ck_listeners_ok ck_ports_closed \
ck_n6a_ok ck_n6b_ok ck_limits_ok ck_published_ok ck_networks_are ck_capture_ok ck_relay_args_ok relay_client_zero \
up_wiring_pure up_wiring_bind up_wiring_client up_wiring_names up_capture_tag down_foreign"

# plant_bug <group>: put the planted bug of the group in place. One function holds them all, so the shell sees a call.
# shellcheck disable=SC2329,SC2016 # each function below is called by name in checks.sh, selftest.sh or run.sh once planted; the sed scripts are patterns for run.sh, not expansions
plant_bug() {
  case "$1" in
    # any text with three dots is an address
    pf_ipv4_ok) pf_ipv4_ok() { case "${1:-}" in *.*.*.*) return 0 ;; esac; return 1; } ;;
    # only the wildcard is not unicast
    pf_unicast_ok) pf_unicast_ok() { pf_ipv4_ok "${1:-}" && [ "$1" != 0.0.0.0 ]; } ;;
    # any text with a slash is a subnet
    pf_cidr_ok) pf_cidr_ok() { case "${1:-}" in */*) return 0 ;; esac; return 1; } ;;
    # treats every subnet as a /24
    pf_in_cidr) pf_in_cidr() { [ "${1%.*}" = "${2%.*.*}" ] || [ "${1%.*}" = "${2%.*}" ]; } ;;
    # one address too far
    pf_nth) pf_nth() { pf_cidr_ok "${1:-}" && echo "${1%.*}.$((${2:-0} + 1))"; } ;;
    # the gateway is taken for the second address
    pf_gateway) pf_gateway() { pf_nth "${1:-}" 2; } ;;
    # only equal subnets overlap
    pf_cidr_overlap) pf_cidr_overlap() { [ "${1:-}" = "${2:-}" ]; } ;;
    # a substring of a line is a member
    pf_in_list) pf_in_list() { [ -n "${1:-}" ] && printf '%s\n' "${2:-}" | grep -F -q -- "$1"; } ;;
    # no interface at all passes
    pf_host_addrs) pf_host_addrs() { printf '%s\n' "${1:-}" | awk '{ for (i = 1; i < NF; i++) if ($i == "inet") { split($(i + 1), a, "/"); print a[1] } }'; } ;;
    # a malformed line is kept
    pf_docker_subnets) pf_docker_subnets() { printf '%s\n' "${1:-}" | grep -v -e ':' -e '^$'; return 0; } ;;
    # the relay is not counted
    pf_container_count) pf_container_count() { case "${2:-}" in hardware) echo $((${1:-0} + 1)) ;; rehearsal) echo $((${1:-0} + 3)) ;; *) return 1 ;; esac; } ;;
    # no cap, no node limit
    pf_plan_ok) pf_plan_ok() { case "${1:-}" in ""|*[!0-9]*|0) return 1 ;; esac; case "${2:-}" in hardware|rehearsal) return 0 ;; esac; return 1; } ;;
    # the sink is not counted, nor the mode
    pf_n6b_plan_ok) pf_n6b_plan_ok() { return 0; } ;;
    # any number is a port base
    pf_port_base_ok) pf_port_base_ok() { case "${1:-}" in ""|*[!0-9]*) return 1 ;; esac; return 0; } ;;
    # one port too many
    pf_ports) pf_ports() { pf_i=0; while [ "$pf_i" -le "${2:-0}" ]; do echo $((${1:-0} + pf_i)); pf_i=$((pf_i + 1)); done; } ;;
    # no sink listener in the rehearsal
    pf_listeners) pf_listeners() { pf_out=""; pf_i=0; while [ "$pf_i" -lt "${2:-0}" ]; do pf_out="$pf_out $((${1:-0} + pf_i))=node$((pf_i + 1)):4001"; pf_i=$((pf_i + 1)); done; printf '%s\n' "${pf_out# }"; } ;;
    # the ports are published on every address
    pf_ports_override) pf_ports_override() { printf 'services:\n  relay:\n    ports:\n'; for pf_p in $(pf_ports "${2:-}" "${3:-}"); do printf '      - "%s:%s"\n' "$pf_p" "$pf_p"; done; } ;;
    # only an empty address is refused
    pf_up_refusal) pf_up_refusal() { [ -n "${4:-}" ] && [ -n "${5:-}" ]; } ;;
    # any address is on an interface
    pf_bind_host_ok) pf_bind_host_ok() { return 0; } ;;
    # the Docker subnets and the gateway are not looked at
    pf_client_host_refusal) pf_client_host_refusal() { if [ "${1:-}" = hardware ]; then pf_in_list "${2:-}" "${3:-}" && return 1; return 0; fi; pf_in_cidr "${2:-}" "${5:-}"; } ;;
    # a name that merely contains the prefix belongs to the run
    pf_leftovers) pf_leftovers() { [ -n "${2:-}" ] || return 0; printf '%s\n' "${1:-}" | grep -F -- "$2" || true; } ;;
    # only the length is looked at
    pf_peer_id_ok) pf_peer_id_ok() { [ "${#1}" -eq 52 ]; } ;;
    # the first id of the first LISTEN line
    pf_peer_id_from_logs) pf_peer_id_from_logs() { printf '%s\n' "${1:-}" | sed -n 's|.*/p2p/||p' | head -n 1; } ;;
    # the same id
    pf_wrong_peer_id) pf_wrong_peer_id() { pf_peer_id_ok "${1:-}" && printf '%s\n' "$1"; } ;;
    # no validation of the parts
    pf_address_line) pf_address_line() { printf '/ip4/%s/tcp/%s/p2p/%s\n' "${1:-}" "${2:-}" "${3:-}"; } ;;
    # the number of lines only
    pf_address_file_ok) pf_address_file_ok() { [ "$(printf '%s\n' "${1:-}" | wc -l | tr -d ' ')" -eq "${4:-0}" ] && [ -n "${1:-}" ]; } ;;
    # a digest or a version anywhere in the file
    ck_dockerfile_pinned) ck_dockerfile_pinned() { printf '%s\n' "${1:-}" | grep -q -e '@sha256:' -e '='; } ;;
    # several lines pass
    pf_dial_fields) pf_dial_fields() { printf '%s\n' "${1:-}" | awk '$1 == "DIAL" { print $2, $3, $4; ok = 1 } END { exit !ok }'; } ;;
    # a byte received does not matter
    ck_dial_refused_by_range) ck_dial_refused_by_range() { case "${1:-}" in "DIAL eof "*) return 0 ;; esac; return 1; } ;;
    # any answer is "no listener"
    ck_dial_no_listener) ck_dial_no_listener() { [ -n "${1:-}" ]; } ;;
    # a connection that was accepted and closed is "not connected"
    ck_dial_not_connected) ck_dial_not_connected() { case "${1:-}" in "DIAL refused "*|"DIAL unreach "*|"DIAL timeout "*|"DIAL eof "*) return 0 ;; esac; return 1; } ;;
    # every refusal counts, whatever the source
    pf_refusals_from) pf_refusals_from() { printf '%s\n' "${1:-}" | grep -c 'refusing connection' || true; } ;;
    # the upstream is never counted
    pf_upstream_opens) pf_upstream_opens() { echo 0; } ;;
    # the source only has to be in the log
    ck_refusal_seen) ck_refusal_seen() { [ -n "${3:-}" ] && printf '%s\n' "${2:-}" | grep -F -q -- "${3}"; } ;;
    # no header check
    pf_listener_rows) pf_listener_rows() { printf '%s\n' "${1:-}" | awk -v ports="${2:-}" 'BEGIN { n = split(ports, p, " "); for (i = 1; i <= n; i++) want[p[i]] = 1 } $1 ~ /^(tcp|udp)/ { port = $4; sub(/^.*:/, "", port); if (port in want) print $1, $4, $6 }'; } ;;
    # each port appears in some row
    ck_listeners_ok) ck_listeners_ok() { ls_text=$1; shift 2; for ls_port in "$@"; do printf '%s\n' "$ls_text" | grep -q ":$ls_port " || return 1; done; } ;;
    # any text is closed
    ck_ports_closed) ck_ports_closed() { [ -n "${1:-}" ]; } ;;
    # only the last line is read
    ck_n6a_ok) ck_n6a_ok() { printf '%s\n' "${1:-}" | tail -n 1 | grep -q '^N6A SEVENTH-SERVED [1-9]'; } ;;
    # an idle connection that closes late passes
    ck_n6b_ok) ck_n6b_ok() { printf '%s\n' "${1:-}" | awk 'NR == 1 { if ($3 + 0 < 11500) bad = 1 } NR == 2 { if ($3 == "never") bad = 1 } END { exit bad || NR != 2 }'; } ;;
    # only the pids
    ck_limits_ok) ck_limits_ok() { [ "${1:-}" = "$PLATFORM_RELAY_PIDS" ]; } ;;
    # only the number of rows
    ck_published_ok) ck_published_ok() { pu_rows=$1; shift 2; [ "$(printf '%s\n' "$pu_rows" | wc -l | tr -d ' ')" -eq "$#" ]; } ;;
    # only the number of networks
    ck_networks_are) ck_networks_are() { na_have=$1; shift; [ "$(printf '%s\n' "$na_have" | wc -w | tr -d ' ')" -eq "$#" ]; } ;;
    # some packet to the port, for any node
    ck_relay_args_ok) ck_relay_args_ok() { [ -n "${1:-}" ] && printf '%s\n' "$1" | grep -q '^timeout ' && [ "$(printf '%s\n' "$1" | grep -c 'socat ')" -ge 1 ]; } ;;
    relay_client_zero) relaysh_mutated 's/.*leading zero.*//' ;;
    ck_capture_ok) ck_capture_ok() { printf '%s\n' "${1:-}" | grep -q "> .*\\.${2:-x}:"; } ;;
    # The wiring groups plant a copy of run.sh with one call taken out (selftest.sh, runsh_mutated).
    up_wiring_pure) runsh_mutated pure 's/^  pf_up_refusal .*$/  :/' ;;
    up_wiring_bind) runsh_mutated bind 's/^  pf_bind_host_ok .*$/  :/' ;;
    up_wiring_client) runsh_mutated client 's/^  pf_client_host_refusal .*$/  :/' ;;
    up_wiring_names) runsh_mutated names 's/^  if \[ -n "$uh_left" \].*$/  :/' ;;
    # the image built by compose again (it carries the label of the project); the node image step is left out because a tree of links cannot be hashed. The sweep by the project label again
    up_capture_tag) runsh_mutated capture 's|^  docker build --progress=plain -t "$CAPTURE_IMAGE" e2e/tcpdump >|  dc build capture >|;s|^  up_node_image$|  :|' ;;
    down_foreign) runsh_mutated down 's|^  stale_sweep - "$PREFIX" .*$|  stale_sweep "$PREFIX" "$PREFIX" \|\| return $?|' ;;
    *) echo "plant_bug: '$1' is no planted bug" >&2; return 1 ;;
  esac
}
