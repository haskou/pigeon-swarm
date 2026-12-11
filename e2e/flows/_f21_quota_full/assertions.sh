# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F21: the assertions A1 to A4 as pure functions. Each takes captured text
# and returns 0 (holds) or 1 (violated); none talks to Docker, so selftest.sh
# proves each one with a planted input that must pass and one that must fail.
# Sourced by flow.sh. POSIX sh only.
#
# The rule is rule (d) of docs/adr/0033-swarm-placement-capacity-and-loss.md
# section 2.5 (at quota) with ADR 0014 error 7 and ADR 0021 section 2.0; the
# assertions hold the rule, never a production number.
#
# The texts (red.sh header). Whole lines, matched whole:
#   error=QUOTA_EXCEEDED | error=INVALID   the typed answer of a refused write
#                                          (standard output of `pigeon-cli put-object`)
#   put object=<64 hex> bytes=<n> node=<addr>   a stored write
#   refused node=<addr> error=QUOTA_EXCEEDED    one refusal the client got before it retried
#   got object=<64 hex> bytes=<n>          a read of `pigeon-cli get-object`
# and in /data/node-status.txt of a node, `<name>=<n>` (decimal, no leading zero):
#   quota_bytes, quota_used_bytes, quota_free_bytes (the room a write may use) and
#   quota_warning_level (how many of the warning fractions the fill has reached).

# f21_only_line <text> <line>: the text is exactly that one line.
f21_only_line() {
  [ "${1:-}" = "${2:-}" ]
}

# f21_a1_ok <valid write answer> <invalid-proof write answer> <status of the full
# node> <object bytes>: the node is full for the object (its free room is smaller
# than the object); a write with a valid proof gets the typed QUOTA_EXCEEDED and
# nothing else; the same write with an invalid proof gets the proof refusal, not
# QUOTA_EXCEEDED (the quota answer comes only after the proof).
f21_a1_ok() {
  m2_is_count "${4:-}" 18 || return 1
  fa1_free=$(m2_counter "${3:-}" quota_free_bytes) || return 1
  [ "$fa1_free" -lt "$4" ] || return 1
  f21_only_line "${1:-}" "error=QUOTA_EXCEEDED" || return 1
  f21_only_line "${2:-}" "error=INVALID"
}

# f21_a2_ok <answer of the retrying client> <address of the full node> <address of
# another node> <object bytes>: the client was refused by the full node with the
# typed answer, then stored the object on another node.
f21_a2_ok() {
  m2_is_count "${4:-}" 18 || return 1
  [ -n "${2:-}" ] || return 1
  [ -n "${3:-}" ] || return 1
  [ "$2" != "$3" ] || return 1
  fa2_refused=$(printf '%s\n' "${1:-}" | grep -x -F -c -- "refused node=$2 error=QUOTA_EXCEEDED") || true
  [ "$fa2_refused" = 1 ] || return 1
  fa2_put=$(printf '%s\n' "${1:-}" | LC_ALL=C awk -v size="$4" -v node="$3" '
    NF == 4 && $1 == "put" && $2 ~ /^object=[0-9a-f]+$/ && length($2) == 71 && $3 == "bytes=" size && $4 == "node=" node { n++ }
    END { print n + 0 }')
  [ "$fa2_put" = 1 ]
}

# f21_a3_ok <earlier object ids, one per line> <object bytes> <read answers>
# <status before the refused writes> <status after the reads>: the full node still
# serves reads and every earlier object is still there, and nothing was evicted:
# its stored bytes did not go down.
f21_a3_ok() {
  m2_is_count "${2:-}" 18 || return 1
  [ -n "${1:-}" ] || return 1
  fa3_n=0
  for fa3_id in $1; do
    case "$fa3_id" in ""|*[!0-9a-f]*) return 1 ;; esac
    [ "${#fa3_id}" -eq 64 ] || return 1
    printf '%s\n' "${3:-}" | grep -x -F -c -- "got object=$fa3_id bytes=$2" | grep -x -q 1 || return 1
    fa3_n=$((fa3_n + 1))
  done
  fa3_lines=$(printf '%s\n' "${3:-}" | grep -c '^got object=') || true
  [ "$fa3_lines" = "$fa3_n" ] || return 1
  fa3_before=$(m2_counter "${4:-}" quota_used_bytes) || return 1
  fa3_after=$(m2_counter "${5:-}" quota_used_bytes) || return 1
  [ "$fa3_after" -ge "$fa3_before" ]
}

# f21_a4_ok <warning fractions of the test, in percent, "a b c"> <observations>:
# every observation `fill=<percent> level=<n>` shows the warning level of the
# node status: the number of fractions the fill has reached, and each of the
# levels 0 to 3 was observed.
f21_a4_ok() {
  fa4_fractions_ok=$(printf '%s\n' "${1:-}" | LC_ALL=C awk '
    NF == 3 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {
      if ($1 + 0 < $2 + 0 && $2 + 0 < $3 + 0 && $3 + 0 <= 100) ok = 1
    }
    END { print ok ? "yes" : "no" }')
  [ "$fa4_fractions_ok" = yes ] || return 1
  printf '%s\n' "${2:-}" | LC_ALL=C awk -v fractions="$1" '
    BEGIN { split(fractions, f, " ") }
    $0 !~ /^fill=[0-9]+ level=[0-3]$/ { bad = 1; next }
    {
      split($1, a, "="); split($2, b, "=")
      want = 0
      for (i = 1; i <= 3; i++) if (a[2] + 0 >= f[i] + 0) want++
      if (want != b[2] + 0) bad = 1
      seen[b[2] + 0] = 1
      lines++
    }
    END { if (bad || !lines || !seen[0] || !seen[1] || !seen[2] || !seen[3]) exit 1 }'
}
