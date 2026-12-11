# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F03: the assertions A1 to A3 as pure functions. Each takes exit codes and
# captured text and returns 0 (holds) or 1 (violated); none talks to Docker, so
# selftest.sh proves each one with a planted input that must pass and one that
# must fail. Sourced by flow.sh. POSIX sh only.
#
# The texts (red.sh header): standard output of `create-identity` holds the whole
# line `account-id <64 hex>`; standard output of `fetch-records` holds the three
# whole lines `IdentityDoc <hex>`, `DeviceList <hex>` and `Profile <hex>`, each
# once, with the record's canonical bytes as lower-case hex of even length;
# standard output of `receive --expect-stdin` holds the whole line `payload matches`.

# f03_records <fetch-records output>: prints the three record lines, in the order
# IdentityDoc, DeviceList, Profile, each `<kind> <hex>`. Exit 1 when one is
# missing, appears twice, is empty, is not lower-case hex of even length.
f03_records() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk '
    NF == 2 && $1 ~ /^(IdentityDoc|DeviceList|Profile)$/ {
      if ($2 !~ /^[0-9a-f]+$/ || length($2) % 2 != 0) bad = 1
      seen[$1]++
      line[$1] = $1 " " $2
    }
    END {
      if (bad || seen["IdentityDoc"] != 1 || seen["DeviceList"] != 1 || seen["Profile"] != 1) exit 1
      print line["IdentityDoc"]; print line["DeviceList"]; print line["Profile"]
    }'
}

# f03_a1_ok <create exit code> <create stdout> <send exit code>: an identity was
# created through one node and a message was put in its mailbox.
f03_a1_ok() {
  [ "${1:-}" = 0 ] || return 1
  f01_account_id "${2:-}" >/dev/null || return 1
  [ "${3:-}" = 0 ]
}

# f03_a2_ok <records through the first node> <records through the second node>:
# the IdentityDoc, the DeviceList and the Profile fetched through a second node
# that the client never used are byte-identical to those of the first.
f03_a2_ok() {
  fa2_first=$(f03_records "${1:-}") || return 1
  fa2_second=$(f03_records "${2:-}") || return 1
  [ "$fa2_first" = "$fa2_second" ]
}

# f03_a3_ok <receive exit code> <receive stdout>: receive through the second node
# returned the same message: it exited 0 and the payload matched.
f03_a3_ok() {
  [ "${1:-}" = 0 ] || return 1
  printf '%s\n' "${2:-}" | grep -x -F -q -- "payload matches"
}
