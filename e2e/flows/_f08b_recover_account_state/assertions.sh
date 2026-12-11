# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F08b: the assertions A1 to A5 as pure functions. Each takes captured text
# and returns 0 (holds) or 1 (violated); none talks to Docker, so selftest.sh
# proves each one with a planted input that must pass and one that must fail.
# Sourced by flow.sh. POSIX sh only.
#
# The rules: the recovery of ADR 0001 section 2.5.2 with the list-first order, and
# the history synchronisation of docs/adr/0035-history-synchronisation.md:
# section 2.7.2 item 6 (every request
# that is not authorised is answered `DENIED`, the same whether or not the
# account, the device or any object is known) and section 2.7.4 item 4 (a node that
# holds no list fails closed and never authorises on a list a device offers: the
# older-list attack).
#
# The texts (red.sh header). Whole lines, matched whole:
#   published account-state=yes markers=<n>    of `pigeon-cli publish-state`
#   marker=<64 hex>                            one per marker, after it
#   device-listed                              of `pigeon-cli restore-state`, stderr:
#                                              the node's list names this device
#   restore-requested                          the restore asked for the objects (stderr)
#   restored account-state=yes markers=<n>     of `restore-state`, stdout, then marker=<64 hex>
#   history objects=<n>                        of `pigeon-cli request-history`, then
#                                              object=<64 hex> lines
#   error=DENIED                               the one refusal answer of ADR 0035
#   device_lists_held=<n>                      status file of a node

# f08b_ids <text> <prefix>: prints the sorted ids of the lines `<prefix><64 hex>`;
# exit 1 for none, a malformed line starting with the prefix, or an id twice.
f08b_ids() {
  fi_out=$(printf '%s\n' "${1:-}" | LC_ALL=C awk -v prefix="${2:-}" '
    index($0, prefix) == 1 {
      id = substr($0, length(prefix) + 1)
      if (id !~ /^[0-9a-f]+$/ || length(id) != 64 || (id in seen)) bad = 1
      seen[id] = 1; n++; print id }
    END { if (bad || n == 0) exit 1 }') || return 1
  printf '%s\n' "$fi_out" | LC_ALL=C sort
}

# f08b_one_line <text> <line>: the line is in the text exactly once.
f08b_one_line() {
  [ "$(printf '%s\n' "${1:-}" | grep -x -F -c -- "${2:-}")" = 1 ]
}

# f08b_line_no <text> <line>: the number of the one line that is that text.
f08b_line_no() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v want="${2:-}" '$0 == want { n++; at = NR } END { if (n != 1) exit 1; print at }'
}

# f08b_a1_ok <publish output> <markers>: a device published its account state and
# the known set of markers: the one summary line with that count and one marker id
# line per marker.
f08b_a1_ok() {
  m2_is_count "${2:-}" || return 1
  f08b_one_line "${1:-}" "published account-state=yes markers=$2" || return 1
  fa1_ids=$(f08b_ids "${1:-}" "marker=") || return 1
  [ "$(printf '%s\n' "$fa1_ids" | grep -c .)" = "$2" ]
}

# f08b_a2_ok <published output> <restore standard output> <restore standard
# error> <markers> <recover exit code>: a new device recovered from the seed, its
# list was in the node before the restore asked for any object, and the restore
# returned the account state and every marker that was published.
f08b_a2_ok() {
  [ "${5:-}" = 0 ] || return 1
  m2_is_count "${4:-}" || return 1
  fa2_listed=$(f08b_line_no "${3:-}" "device-listed") || return 1
  fa2_asked=$(f08b_line_no "${3:-}" "restore-requested") || return 1
  [ "$fa2_listed" -lt "$fa2_asked" ] || return 1
  f08b_one_line "${2:-}" "restored account-state=yes markers=$4" || return 1
  fa2_published=$(f08b_ids "${1:-}" "marker=") || return 1
  fa2_restored=$(f08b_ids "${2:-}" "marker=") || return 1
  [ "$fa2_published" = "$fa2_restored" ] || return 1
  [ "$(printf '%s\n' "$fa2_restored" | grep -c .)" = "$4" ]
}

# f08b_a3_ok <text a node could see> <secrets, one per line>: canary. The captured
# text of the node logs and status files is not empty and holds none of the
# secrets (the marker plaintexts and every written form of the seed), each at
# least 16 characters long.
f08b_a3_ok() {
  [ -n "${1:-}" ] || return 1
  [ -n "${2:-}" ] || return 1
  fa3_secrets=$2
  for fa3_secret in $fa3_secrets; do
    [ "${#fa3_secret}" -ge 16 ] || return 1
    if printf '%s\n' "$1" | grep -F -q -- "$fa3_secret"; then return 1; fi
  done
  return 0
}

# f08b_a4_ok <answer of a revoked device> <answer of an active device> <objects>:
# a node that holds the list refuses the revoked device with the one answer
# `DENIED` and nothing else (no timeout, no crash, no generic error); control: the
# same request by an active device of the same list returns the objects.
f08b_a4_ok() {
  m2_is_count "${3:-}" || return 1
  [ "${1:-}" = "error=DENIED" ] || return 1
  f08b_one_line "${2:-}" "history objects=$3" || return 1
  fa4_ids=$(f08b_ids "${2:-}" "object=") || return 1
  [ "$(printf '%s\n' "$fa4_ids" | grep -c .)" = "$3" ]
}

# f08b_a5_ok <answer of the revoked device> <status of the node before the
# request>: the older-list attack. The node held no DeviceList of the account and
# answers a revoked device that offers an older, validly signed list with the same
# `DENIED`.
f08b_a5_ok() {
  fa5_held=$(printf '%s\n' "${2:-}" | LC_ALL=C awk '
    index($0, "device_lists_held=") == 1 {
      v = substr($0, 19)
      if (v ~ /^(0|[1-9][0-9]*)$/ && length(v) <= 9) { n++; found = v } else { n += 2 } }
    END { if (n != 1) exit 1; print found }') || return 1
  [ "$fa5_held" = 0 ] || return 1
  [ "${1:-}" = "error=DENIED" ]
}
