# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F28: the assertions A1 to A5 as pure functions. Each takes captured text
# and returns 0 (holds) or 1 (violated); none talks to Docker, so selftest.sh
# proves each one with a planted input that must pass and one that must fail.
# Sourced by flow.sh. POSIX sh only.
#
# The rule is the design of the two modes (the hysteresis of
# 1.25 T and 0.75 T, nothing deleted before k copies are confirmed) with rule (f)
# of docs/adr/0033-swarm-placement-capacity-and-loss.md section 2.7 (the switch to
# full only after the smoothed N stayed under 0.75 T for the dwell; the switch
# toward k mode has none). The assertions hold the rule, never a production number:
# T, k and the dwell are values of the test.
#
# The texts (red.sh header). Whole lines, matched whole:
#   node=<name> mode=<full|k> objects_held=<n>   one line per live node, put together
#                                  by the flow from the status file of the node
#   object=<64 hex> copies=<n>     the confirmed copies of an object (`pigeon-cli copies`)
#   deleted object=<64 hex> confirmed=<n>  a delete a node made, with the copies
#                                  that were confirmed when it deleted (status file)
#   object=<64 hex> sha256=<64 hex>  the digest of an object written or read back

# f28_nodes <node lines> <mode> <objects held>: prints the number of node lines
# when every line is `node=<name> mode=<mode> objects_held=<n>` with exactly that
# mode and that many objects, and no name twice. Exit 1 otherwise or for none.
f28_nodes() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v mode="${2:-}" -v held="${3:-}" '
    $0 == "" { next }
    NF == 3 && $1 ~ /^node=.+$/ && $2 == "mode=" mode && $3 == "objects_held=" held {
      if ($1 in seen) bad = 1
      seen[$1] = 1; n++; next }
    { bad = 1 }
    END { if (bad || n == 0) exit 1; print n }'
}

# f28_a1_ok <node lines> <objects written> <N> <T>: with N at most T every node is
# in full mode and holds every object.
f28_a1_ok() {
  m2_is_count "${2:-}" || return 1
  m2_is_count "${3:-}" || return 1
  m2_is_count "${4:-}" || return 1
  [ "$3" -le "$4" ] || return 1
  fa1_n=$(f28_nodes "${1:-}" full "$2") || return 1
  [ "$fa1_n" = "$3" ]
}

# f28_a2_ok <node lines> <copy lines> <k> <objects written> <N> <T>: after growth
# past 1.25 T (4 N > 5 T) every node reports k mode and each object has at least
# k confirmed copies.
f28_a2_ok() {
  m2_is_count "${3:-}" || return 1
  m2_is_count "${4:-}" || return 1
  m2_is_count "${5:-}" || return 1
  m2_is_count "${6:-}" || return 1
  [ $((4 * $5)) -gt $((5 * $6)) ] || return 1
  fa2_n=$(printf '%s\n' "${1:-}" | LC_ALL=C awk '
    $0 == "" { next }
    NF == 3 && $1 ~ /^node=.+$/ && $2 == "mode=k" && $3 ~ /^objects_held=(0|[1-9][0-9]*)$/ {
      if ($1 in seen) bad = 1
      seen[$1] = 1; n++; next }
    { bad = 1 }
    END { if (bad || n == 0) exit 1; print n }') || return 1
  [ "$fa2_n" = "$5" ] || return 1
  printf '%s\n' "${2:-}" | LC_ALL=C awk -v k="$3" -v want="$4" '
    $0 == "" { next }
    NF == 2 && $1 ~ /^object=[0-9a-f]+$/ && length($1) == 71 && $2 ~ /^copies=(0|[1-9][0-9]*)$/ && length($2) <= 16 {
      if ($1 in seen) bad = 1
      seen[$1] = 1; n++
      if (substr($2, 8) + 0 < k + 0) bad = 1
      next }
    { bad = 1 }
    END { if (bad || n != want + 0) exit 1 }'
}

# f28_a3_ok <delete lines> <k>: no object was deleted from a node before its k
# copies were confirmed: at least one delete happened (otherwise the rule was
# never exercised) and every one of them confirmed at least k copies.
f28_a3_ok() {
  m2_is_count "${2:-}" || return 1
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v k="$2" '
    $0 == "" { next }
    NF == 3 && $1 == "deleted" && $2 ~ /^object=[0-9a-f]+$/ && length($2) == 71 && $3 ~ /^confirmed=(0|[1-9][0-9]*)$/ && length($3) <= 18 {
      n++
      if (substr($3, 11) + 0 < k + 0) bad = 1
      next }
    { bad = 1 }
    END { if (bad || n == 0) exit 1 }'
}

# f28_a4_ok <node lines> <objects written> <N> <T>: after shrinking below 0.75 T
# (4 N < 3 T) the mode is full again and every remaining node holds everything.
f28_a4_ok() {
  m2_is_count "${2:-}" || return 1
  m2_is_count "${3:-}" || return 1
  m2_is_count "${4:-}" || return 1
  [ $((4 * $3)) -lt $((3 * $4)) ] || return 1
  fa4_n=$(f28_nodes "${1:-}" full "$2") || return 1
  [ "$fa4_n" = "$3" ]
}

# f28_a5_ok <digests written> <digests read back>: every object written at the
# start reads back byte-identical at the end: the same lines `object=<id>
# sha256=<digest>`, none missing, none twice, none extra.
f28_a5_ok() {
  fa5_w=$(f28_digests "${1:-}") || return 1
  fa5_r=$(f28_digests "${2:-}") || return 1
  [ "$fa5_w" = "$fa5_r" ]
}

# f28_digests <lines>: the lines `object=<64 hex> sha256=<64 hex>` sorted; exit 1
# for none, a malformed line or an object twice.
f28_digests() {
  fd_out=$(printf '%s\n' "${1:-}" | LC_ALL=C awk '
    $0 == "" { next }
    NF == 2 && $1 ~ /^object=[0-9a-f]+$/ && length($1) == 71 && $2 ~ /^sha256=[0-9a-f]+$/ && length($2) == 71 {
      if ($1 in seen) bad = 1
      seen[$1] = 1; n++; print; next }
    { bad = 1 }
    END { if (bad || n == 0) exit 1 }') || return 1
  printf '%s\n' "$fd_out" | LC_ALL=C sort
}
