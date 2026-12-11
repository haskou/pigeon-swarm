# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F22b: the assertions ML1, ML2a, ML2b and ML3 as pure functions. Each takes
# captured text and returns 0 (holds) or 1 (violated); none talks to Docker, so
# selftest.sh proves each one with a planted input that must pass and one that
# must fail. Sourced by flow.sh. POSIX sh only.
#
# The rule is rule (e) of docs/adr/0033-swarm-placement-capacity-and-loss.md
# section 2.6 (a read that finds no live copy returns the typed ObjectUnavailable,
# which carries the object key and the number of holders asked and nothing else; a
# node never declares an object lost, deleted or not found) and the durable outbox
# of docs/adr/0021 section 2.6.2 (a text whose copy a node took and that was lost is
# sealed again once: same message id, a new blob, shown once, acknowledged). The
# assertions hold the rule, never a production number.
#
# The texts (red.sh header). Whole lines, matched whole:
#   object=<64 hex> copies=<n>     the first line of `pigeon-cli copies`
#   holder=<addr>                  one line per live holder, after it
#   got object=<64 hex> bytes=<n>  a read of `pigeon-cli get-object`
#   error=ObjectUnavailable object=<64 hex> holders_asked=<n>
#                                  a read that found no live copy
#   node=<name> error=ObjectUnavailable object=<64 hex> holders_asked=<n>
#                                  the answer of one live node, put together by the flow
#   republished old=<64 hex> new=<64 hex>   the output of `pigeon-cli republish`
#   blob_sha256=<64 hex>           a line of `pigeon-cli copies`, after the object line: the
#                                  SHA-256 of the blob a node stores for the object (read from
#                                  the node's copy, never from the sender's outbox, which holds
#                                  no blob or digest of a copy a node took)
#   message=<32 hex> state=<name> object=<64 hex>
#                                  one line per message of `pigeon-cli outbox-state`
#   received message=<32 hex>      one line per message that `pigeon-cli receive` shows

# f22b_is_id <text>: 64 lower-case hex characters (an object key or a blob digest).
f22b_is_id() {
  case "${1:-}" in ""|*[!0-9a-f]*) return 1 ;; esac
  [ "${#1}" -eq 64 ]
}

# f22b_is_mid <text>: 32 lower-case hex characters (a message id).
f22b_is_mid() {
  case "${1:-}" in ""|*[!0-9a-f]*) return 1 ;; esac
  [ "${#1}" -eq 32 ]
}

# f22b_is_seconds <text>: a decimal number of seconds, 0 allowed, no leading zero.
f22b_is_seconds() {
  case "${1:-}" in ""|*[!0-9]*) return 1 ;; 0) return 0 ;; 0*) return 1 ;; esac
  [ "${#1}" -le 9 ]
}

# f22b_one_line <text>: prints the one non-empty line of the text; exit 1 for none or several.
f22b_one_line() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk 'NF > 0 { n++; line = $0 } END { if (n != 1) exit 1; print line }'
}

# f22b_sorted_set <lines>: the non-empty lines, sorted; exit 1 when there is none or one is twice.
f22b_sorted_set() {
  fs_set=$(printf '%s\n' "${1:-}" | LC_ALL=C awk '
    NF == 0 { next }
    ($0 in seen) { bad = 1 }
    { seen[$0] = 1; n++; print }
    END { if (bad || n == 0) exit 1 }') || return 1
  printf '%s\n' "$fs_set" | LC_ALL=C sort
}

# f22b_got_ok <read answer> <object id> <object bytes>: the answer is the one line
# `got object=<id> bytes=<n>` of this object.
f22b_got_ok() {
  f22b_is_id "${2:-}" || return 1
  m2_is_count "${3:-}" || return 1
  fg_line=$(f22b_one_line "${1:-}") || return 1
  [ "$fg_line" = "got object=$2 bytes=$3" ]
}

# f22b_unavailable_ok <read answer> <object id>: the answer is the one line of the
# typed error for this object: the error name, the object key and the number of
# holders asked, nothing else.
f22b_unavailable_ok() {
  f22b_is_id "${2:-}" || return 1
  fu_line=$(f22b_one_line "${1:-}") || return 1
  printf '%s\n' "$fu_line" | LC_ALL=C awk -v id="$2" '
    NF == 3 && $1 == "error=ObjectUnavailable" && $2 == "object=" id \
      && $3 ~ /^holders_asked=(0|[1-9][0-9]*)$/ && length($3) <= 23 { ok = 1 }
    END { exit !ok }'
}

# f22b_copies <copies output> <object id>: prints <n> of the one line
# `object=<id> copies=<n>`; exit 1 when it is absent or twice.
f22b_copies() {
  [ -n "${2:-}" ] || return 1
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v id="$2" '
    NF == 2 && $1 == "object=" id && $2 ~ /^copies=(0|[1-9][0-9]*)$/ && length($2) <= 17 { n++; c = substr($2, 8) }
    END { if (n != 1) exit 1; print c }'
}

# f22b_holder_list <copies output>: the addresses of the `holder=<addr>` lines,
# sorted; exit 1 when there is none, one is empty or one is twice.
f22b_holder_list() {
  fh_raw=$(printf '%s\n' "${1:-}" | LC_ALL=C awk '
    index($0, "holder=") == 1 { a = substr($0, 8); if (a == "") bad = 1; print a }
    END { if (bad) exit 1 }') || return 1
  f22b_sorted_set "$fh_raw"
}

# f22b_ml1_ok <control read> <copies before the stop> <stopped addresses> <read
# after the stop> <seconds that read took> <read deadline in seconds> <object id>
# <object bytes>: the object was readable (control); the nodes that were stopped
# are exactly the holders of the object, one line per address; the read from a
# live node then ended with the typed ObjectUnavailable inside the deadline.
f22b_ml1_ok() {
  f22b_is_id "${7:-}" || return 1
  f22b_got_ok "${1:-}" "$7" "${8:-}" || return 1
  fm1_n=$(f22b_copies "${2:-}" "$7") || return 1
  m2_is_count "$fm1_n" || return 1
  fm1_holders=$(f22b_holder_list "${2:-}") || return 1
  [ "$(printf '%s\n' "$fm1_holders" | grep -c .)" = "$fm1_n" ] || return 1
  fm1_stopped=$(f22b_sorted_set "${3:-}") || return 1
  [ "$fm1_stopped" = "$fm1_holders" ] || return 1
  f22b_unavailable_ok "${4:-}" "$7" || return 1
  f22b_is_seconds "${5:-}" || return 1
  m2_is_count "${6:-}" || return 1
  [ "$5" -le "$6" ]
}

# f22b_ml3_ok <answers> <live node names> <object id>: every live node, each once
# and no other, answered the read of the lost object with the typed
# ObjectUnavailable; a "lost", "deleted" or "not found" answer, a copy, a missing
# answer and an extra node all fail.
f22b_ml3_ok() {
  f22b_is_id "${3:-}" || return 1
  fm3_live=$(f22b_sorted_set "${2:-}") || return 1
  fm3_raw=$(printf '%s\n' "${1:-}" | LC_ALL=C awk -v id="$3" '
    NF == 0 { next }
    NF == 4 && $1 ~ /^node=.+$/ && $2 == "error=ObjectUnavailable" && $3 == "object=" id \
      && $4 ~ /^holders_asked=(0|[1-9][0-9]*)$/ && length($4) <= 23 {
      name = substr($1, 6)
      if (name in seen) bad = 1
      seen[name] = 1; print name; next }
    { bad = 1 }
    END { if (bad) exit 1 }') || return 1
  fm3_named=$(f22b_sorted_set "$fm3_raw") || return 1
  [ "$fm3_named" = "$fm3_live" ]
}

# f22b_outbox_one <outbox-state output> <message id>: prints `<state> <object key>`
# of the one record of the output, which must be the record of this message and
# the only non-empty line; exit 1 for any other shape (a record with a digest or
# any other field is refused: the outbox holds no blob).
f22b_outbox_one() {
  f22b_is_mid "${2:-}" || return 1
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v mid="$2" '
    NF == 0 { next }
    NF == 3 && $1 == "message=" mid && $2 ~ /^state=[A-Za-z]+$/ \
      && $3 ~ /^object=[0-9a-f]+$/ && length($3) == 71 { n++; line = substr($2, 7) " " substr($3, 8); next }
    { bad = 1 }
    END { if (bad || n != 1) exit 1; print line }'
}

# f22b_blob_digest <copies output> <object id>: prints the digest of the one line
# `blob_sha256=<64 hex>` of a `copies` answer that shows at least one live copy of
# the object; exit 1 when the object has no copy, the line is absent or twice, or
# its value is not 64 lower-case hex characters.
f22b_blob_digest() {
  f22b_is_id "${2:-}" || return 1
  fd_n=$(f22b_copies "${1:-}" "$2") || return 1
  m2_is_count "$fd_n" || return 1
  fd_digest=$(printf '%s\n' "${1:-}" | LC_ALL=C awk '
    index($0, "blob_sha256=") == 1 { n++; d = substr($0, 13) }
    END { if (n != 1) exit 1; print d }') || return 1
  f22b_is_id "$fd_digest" || return 1
  printf '%s\n' "$fd_digest"
}

# f22b_ml2a_ok <outbox before the loss> <outbox after the recovery> <message id>
# <lines the recipient showed> <copies answer for the copy before the loss>
# <copies answer for the copy after the recovery>: the text awaited its
# acknowledgement when its copy was lost; after the recovery it is the same
# message, acknowledged; the blob a node stores for it has another SHA-256 than the
# lost one (the one re-seal, never the same bytes again), both digests read from
# the nodes; the recipient showed it exactly once.
f22b_ml2a_ok() {
  fm2_before=$(f22b_outbox_one "${1:-}" "${3:-}") || return 1
  fm2_after=$(f22b_outbox_one "${2:-}" "$3") || return 1
  [ "${fm2_before%% *}" = AwaitingAcknowledgement ] || return 1
  [ "${fm2_after%% *}" = Acknowledged ] || return 1
  fm2_old=$(f22b_blob_digest "${5:-}" "${fm2_before#* }") || return 1
  fm2_new=$(f22b_blob_digest "${6:-}" "${fm2_after#* }") || return 1
  [ "$fm2_old" != "$fm2_new" ] || return 1
  fm2_shown=$(printf '%s\n' "${4:-}" | grep -x -F -c -- "received message=$3") || true
  [ "$fm2_shown" = 1 ] || return 1
  fm2_all=$(printf '%s\n' "${4:-}" | grep -c .) || true
  [ "$fm2_all" = 1 ]
}

# f22b_ml2b_ok <republish output> <old object id> <read of the old id> <read of
# the new id> <object bytes>: the device restored the object under a new object
# id, which reads back whole, and the old id stays the typed ObjectUnavailable.
f22b_ml2b_ok() {
  f22b_is_id "${2:-}" || return 1
  fm2b_line=$(f22b_one_line "${1:-}") || return 1
  fm2b_new=${fm2b_line##* new=}
  f22b_is_id "$fm2b_new" || return 1
  [ "$fm2b_new" != "$2" ] || return 1
  [ "$fm2b_line" = "republished old=$2 new=$fm2b_new" ] || return 1
  f22b_got_ok "${4:-}" "$fm2b_new" "${5:-}" || return 1
  f22b_unavailable_ok "${3:-}" "$2"
}
