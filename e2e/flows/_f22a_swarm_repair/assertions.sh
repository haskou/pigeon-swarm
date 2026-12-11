# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F22a: the assertions A1 to A4 as pure functions. Each takes captured text
# and returns 0 (holds) or 1 (violated); none talks to Docker, so selftest.sh
# proves each one with a planted input that must pass and one that must fail.
# Sourced by flow.sh. POSIX sh only.
#
# The rule is rule (f) of docs/adr/0033-swarm-placement-capacity-and-loss.md
# section 2.7 (repair runs in `k` mode and re-replicates an object that has fewer
# than `k` live copies after the grace of the holder's absence; a shorter absence
# triggers nothing) and rule (e) section 2.6 (a read that finds no live copy is
# the typed ObjectUnavailable). The assertions hold the rule, never a production
# number.
#
# The texts (red.sh header). Whole lines, matched whole:
#   object=<64 hex> copies=<n>     the first line of `pigeon-cli copies`
#   holder=<addr>                  one line per live holder, after it
#   got object=<64 hex> bytes=<n>  a read of `pigeon-cli get-object`
#   error=ObjectUnavailable        a read that found no live copy
#   node=<name> repair_copies_made=<n>   the counter of the status file of a node
#                                  (cumulative copies it made for a repair), one
#                                  line per live node, put together by the flow

# f22a_copies <copies output> <object id>: prints <n> of the one line
# `object=<id> copies=<n>`; exit 1 when it is absent or twice.
f22a_copies() {
  [ -n "${2:-}" ] || return 1
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v id="$2" '
    NF == 2 && $1 == "object=" id && $2 ~ /^copies=(0|[1-9][0-9]*)$/ && length($2) <= 17 { n++; c = substr($2, 8) }
    END { if (n != 1) exit 1; print c }'
}

# f22a_holders <copies output>: the number of `holder=<addr>` lines, each address
# different and not empty; exit 1 when an address is repeated or empty.
f22a_holders() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk '
    index($0, "holder=") == 1 { a = substr($0, 8); if (a == "" || (a in seen)) bad = 1; seen[a] = 1; n++ }
    END { if (bad) exit 1; print n + 0 }'
}

# f22a_repair_total <lines>: the sum of `repair_copies_made` over the lines
# `node=<name> repair_copies_made=<n>`, one per node. Exit 1 for no line, a name
# twice or a malformed line.
f22a_repair_total() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk '
    $0 == "" { next }
    NF == 2 && $1 ~ /^node=.+$/ && $2 ~ /^repair_copies_made=(0|[1-9][0-9]*)$/ && length($2) <= 28 {
      if ($1 in seen) bad = 1
      seen[$1] = 1; total += substr($2, 20); n++; next }
    { bad = 1 }
    END { if (bad || n == 0) exit 1; print total }'
}

# f22a_a1_ok <copies output> <k> <object id>: in k mode the object has k holders:
# k copies and k distinct live holders.
f22a_a1_ok() {
  m2_is_count "${2:-}" || return 1
  fa1_copies=$(f22a_copies "${1:-}" "${3:-}") || return 1
  [ "$fa1_copies" = "$2" ] || return 1
  fa1_holders=$(f22a_holders "${1:-}") || return 1
  [ "$fa1_holders" = "$2" ]
}

# f22a_a2_ok <copies output after the stop, before the grace ends> <k> <object id>
# <repair lines before the stop> <repair lines before the grace ends>: one holder
# is gone, the object has k - 1 live copies, and no node made a repair copy:
# a reboot is not a repair.
f22a_a2_ok() {
  m2_is_count "${2:-}" || return 1
  fa2_copies=$(f22a_copies "${1:-}" "${3:-}") || return 1
  [ "$fa2_copies" = "$(( $2 - 1 ))" ] || return 1
  fa2_before=$(f22a_repair_total "${4:-}") || return 1
  fa2_after=$(f22a_repair_total "${5:-}") || return 1
  [ "$fa2_after" = "$fa2_before" ]
}

# f22a_a3_ok <copies output after the grace> <k> <object id> <address of the
# stopped holder> <repair lines before> <repair lines after>: the object has k
# live copies again, none of them on the stopped node, and the nodes made at least
# one repair copy.
f22a_a3_ok() {
  m2_is_count "${2:-}" || return 1
  [ -n "${4:-}" ] || return 1
  fa3_copies=$(f22a_copies "${1:-}" "${3:-}") || return 1
  [ "$fa3_copies" = "$2" ] || return 1
  fa3_holders=$(f22a_holders "${1:-}") || return 1
  [ "$fa3_holders" = "$2" ] || return 1
  if printf '%s\n' "${1:-}" | grep -x -F -q -- "holder=$4"; then return 1; fi
  fa3_before=$(f22a_repair_total "${5:-}") || return 1
  fa3_after=$(f22a_repair_total "${6:-}") || return 1
  [ "$fa3_after" -gt "$fa3_before" ]
}

# f22a_a4_ok <read answers> <object id> <object bytes> <number of reads>: the object
# stayed readable throughout: every read, the one right after the stop, the one
# before the grace ends and the one after the repair, returned the object.
f22a_a4_ok() {
  m2_is_count "${3:-}" || return 1
  m2_is_count "${4:-}" || return 1
  [ -n "${2:-}" ] || return 1
  fa4_got=$(printf '%s\n' "${1:-}" | grep -x -F -c -- "got object=$2 bytes=$3") || true
  [ "$fa4_got" = "$4" ] || return 1
  fa4_all=$(printf '%s\n' "${1:-}" | grep -c .) || true
  [ "$fa4_all" = "$4" ]
}
