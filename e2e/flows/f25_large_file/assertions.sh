# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F25: the assertions A1 to A7 as pure functions. Each takes captured text
# and returns 0 (holds) or 1 (violated); none talks to Docker, so selftest.sh
# proves each one with a planted input that must pass and one that must fail.
# Sourced by flow.sh. POSIX sh only.
#
# The tokens (run.sh header). The status file /data/node-status.txt of a node
# holds whole lines `<name>=<n>`, once each, <n> decimal without a leading zero
# (at most 18 digits), cumulative since the node started:
#   relay_bytes=<n>        bytes that went through a relayed connection, in either
#                          direction, on this node (as relay or as endpoint)
#   forwarded_bytes=<n>    bytes this node forwarded between two members
#                          (member-node forwarding)
#   forwarding_refused=<n> data-plane requests this node refused because
#                          forwarding is off
# Command output (one whole line, name and value):
#   uploaded object=<64 hex> bytes=<n>     of `pigeon-node object import`
#   pulled object=<64 hex> bytes=<n>       of `pigeon-node object pull`
#   error=ObjectUnavailable                of an `object pull` that failed
# A name that only ends like a token, a value with more than the number, a
# second line or a changed spelling does not match.

# One block: the default block size of the data plane (256 KiB). A data-plane block
# sent through a relay adds at least this much to relay_bytes; identify and DCUtR
# signalling stay far below it.
F25_BLOCK_BYTES=262144
# The smallest file F25 may use: 100 MB.
F25_MIN_FILE_BYTES=100000000

# f25_growth <status before> <status after> <name>: prints how far the counter
# grew. Exit 1 when it is unreadable in either text or went down.
f25_growth() {
  fg_before=$(m2_counter "${1:-}" "${3:-}") || return 1
  fg_after=$(m2_counter "${2:-}" "${3:-}") || return 1
  [ "$fg_after" -ge "$fg_before" ] || return 1
  echo $((fg_after - fg_before))
}

# f25_is_hex64 <text>: 64 lower-case hex digits and nothing else.
f25_is_hex64() {
  case "${1:-}" in ""|*[!0-9a-f]*) return 1 ;; esac
  [ "${#1}" -eq 64 ]
}

# f25_is_size <text>: a decimal number without a leading zero.
f25_is_size() {
  case "${1:-}" in ""|*[!0-9]*|0?*) return 1 ;; esac
  [ "${#1}" -le 18 ]
}

# f25_object_line <command output> <verb> <size>: prints the object id of the one
# line `<verb> object=<64 hex> bytes=<size>`. Exit 1 for no such line or two.
f25_object_line() {
  fol_lines=$(printf '%s\n' "${1:-}" | LC_ALL=C awk -v verb="${2:-}" -v size="${3:-}" '
    NF == 3 && $1 == verb && $2 ~ /^object=[0-9a-f]+$/ && length($2) == 71 && $3 == "bytes=" size { print substr($2, 8) }')
  case "$fol_lines" in ""|*"
"*) return 1 ;; esac
  printf '%s\n' "$fol_lines"
}

# f25_a1_ok <file bytes> <sha-256 of the file> <upload output>: the generated file
# is at least 100 MB, its SHA-256 is recorded, and the upload printed one object
# line of exactly that many bytes.
f25_a1_ok() {
  f25_is_size "${1:-}" || return 1
  [ "$1" -ge "$F25_MIN_FILE_BYTES" ] || return 1
  f25_is_hex64 "${2:-}" || return 1
  f25_object_line "${3:-}" uploaded "$1" >/dev/null
}

# f25_a2_ok <object id> <file bytes> <pull output>: the explicit pull on the second
# node printed the one `pulled` line of that object and size.
f25_a2_ok() {
  f25_is_hex64 "${1:-}" || return 1
  f25_is_size "${2:-}" || return 1
  fa2_id=$(f25_object_line "${3:-}" pulled "$2") || return 1
  [ "$fa2_id" = "$1" ]
}

# f25_a3_ok <sha-256 recorded> <sha-256 of the download>: the download from the
# second node is the file that was uploaded.
f25_a3_ok() {
  f25_is_hex64 "${1:-}" || return 1
  f25_is_hex64 "${2:-}" || return 1
  [ "$1" = "$2" ]
}

# f25_a4_ok <status before> <status after>: on the direct path the relay byte
# counter of a node did not move during the transfer.
f25_a4_ok() {
  fa4_grown=$(f25_growth "${1:-}" "${2:-}" relay_bytes) || return 1
  [ "$fa4_grown" -eq 0 ]
}

# f25_a5_ok <status before> <status after>: control. A relayed signalling exchange
# moved the relay byte counter, so the counter is alive.
f25_a5_ok() {
  fa5_grown=$(f25_growth "${1:-}" "${2:-}" relay_bytes) || return 1
  [ "$fa5_grown" -gt 0 ]
}

# f25_a6_ok <file bytes> <sha-256 recorded> <sha-256 of the download> <status of r
# before> <status of r after>: forwarded path. The download is equal, r forwarded
# at least the file size, and r's relay bytes grew by less than one block.
f25_a6_ok() {
  f25_is_size "${1:-}" || return 1
  f25_a3_ok "${2:-}" "${3:-}" || return 1
  fa6_forwarded=$(f25_growth "${4:-}" "${5:-}" forwarded_bytes) || return 1
  fa6_relayed=$(f25_growth "${4:-}" "${5:-}" relay_bytes) || return 1
  [ "$fa6_forwarded" -ge "$1" ] || return 1
  [ "$fa6_relayed" -lt "$F25_BLOCK_BYTES" ]
}

# f25_a7_ok <pull output of b> <status of r before> <status of r after>: forwarding
# off. b reports ObjectUnavailable, r reports its forwarding refusal, and r's
# relay bytes grew by less than one block: the data did not fall back to the relay.
f25_a7_ok() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk '$0 == "error=ObjectUnavailable" { n++ } END { exit n != 1 }' || return 1
  fa7_refused=$(f25_growth "${2:-}" "${3:-}" forwarding_refused) || return 1
  fa7_relayed=$(f25_growth "${2:-}" "${3:-}" relay_bytes) || return 1
  [ "$fa7_refused" -ge 1 ] || return 1
  [ "$fa7_relayed" -lt "$F25_BLOCK_BYTES" ]
}
