# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F20: the assertions A1 to A6 as pure functions. Each takes exit codes and
# captured text and returns 0 (holds) or 1 (violated); none talks to Docker, so
# selftest.sh proves each one with a planted input that must pass and one that
# must fail. Sourced by flow.sh. POSIX sh only.
#
# The texts (red.sh header). `pigeon-cli fetch-records` prints whole lines:
#   IdentityDoc <hex>            the IdentityDoc the node serves
#   DeviceList <hex>             the DeviceList the node serves, or `DeviceList empty`
#                                for a sealed account
#   DeviceList-version <n>       its version, decimal without a leading zero
#   Seal <hex> | Seal none       the seal the node holds, or none
#   Seal-verified yes | no       whether the seal verifies under the frozen IdentityDoc
# and, for an account the node holds nothing of, the one line `not-found`.
# Any command that talks to a node of a network prints on standard error the whole
# line `connected network=<hex id>`; the seal command prints on standard output
# the whole line `sealed account=<64 hex>`. The status file /data/node-status.txt
# of a node holds whole lines `<name>=<n>`; `encrypted_objects=<n>` counts the
# mailbox blobs, history objects and other encrypted objects the node stores.
# The bridge node is configured by the one environment line
# `PIGEON_BRIDGE_PAIR=<hex id of X>,<hex id of Y>`; deny by default means that no
# line starting with PIGEON_BRIDGE is there.

# f20_not_found <text>: the answer is the one line `not-found` and nothing else.
f20_not_found() {
  [ "${1:-}" = "not-found" ]
}

# f20_pair_on <node environment text> <hex id of X> <hex id of Y>: the node is
# configured to bridge exactly the pair (X, Y).
f20_pair_on() {
  [ -n "${2:-}" ] || return 1
  [ -n "${3:-}" ] || return 1
  printf '%s\n' "${1:-}" | grep -x -F -q -- "PIGEON_BRIDGE_PAIR=$2,$3"
}

# f20_no_connection <standard error> <network hex id>: no line of the run says the
# client connected to that network: the client never reached a node of it.
f20_no_connection() {
  [ -n "${2:-}" ] || return 1
  if printf '%s\n' "${1:-}" | grep -x -F -q -- "connected network=$2"; then return 1; fi
  return 0
}

# f20_a1_ok <records of Y before> <records of Y after> <records of X> <standard
# error of the publish run> <hex id of Y> <environment of the bridge> <hex id of X>:
# with the pair enabled, a newer public record published in X is in Y afterwards
# (the same version and the same DeviceList bytes as in X, newer than before), and
# the client that published it never connected to Y.
f20_a1_ok() {
  fa1_before=$(m2_list_version "${1:-}") || return 1
  fa1_after=$(m2_list_version "${2:-}") || return 1
  fa1_x=$(m2_list_version "${3:-}") || return 1
  f20_no_connection "${4:-}" "${5:-}" || return 1
  f20_pair_on "${6:-}" "${7:-}" "${5:-}" || return 1
  [ "$fa1_before" -lt "$fa1_x" ] || return 1
  [ "$fa1_after" = "$fa1_x" ] || return 1
  fa1_ylist=$(m2_hex_line "${2:-}" DeviceList) || return 1
  fa1_xlist=$(m2_hex_line "${3:-}" DeviceList) || return 1
  [ "$fa1_ylist" = "$fa1_xlist" ]
}

# f20_a2_ok <answer of X for the identity only in X> <answer of Y for it>: control
# and rule. The identity is in X (a verified IdentityDoc line) and Y answers
# `not-found`: the record of an identity that is not in Y is not copied to Y.
f20_a2_ok() {
  m2_hex_line "${1:-}" IdentityDoc >/dev/null || return 1
  f20_not_found "${2:-}"
}

# f20_a3_ok <status of the node of Y> <status of a node of X>: control and rule.
# The node of X stores at least one encrypted object (the mailbox blob of the run)
# and the node of Y stores none.
f20_a3_ok() {
  fa3_x=$(m2_counter "${2:-}" encrypted_objects) || return 1
  fa3_y=$(m2_counter "${1:-}" encrypted_objects) || return 1
  [ "$fa3_x" -ge 1 ] || return 1
  [ "$fa3_y" -eq 0 ]
}

# f20_a4_ok <records of Y before> <records of Y after> <records of X> <standard
# error of the publish run> <hex id of Y> <environment of the bridge>: with no
# configuration that enables the pair, a still newer record stays in X: Y holds
# the same older version and the same bytes as before, X holds a newer one, and
# the client never connected to Y.
f20_a4_ok() {
  fa4_before=$(m2_list_version "${1:-}") || return 1
  fa4_after=$(m2_list_version "${2:-}") || return 1
  fa4_x=$(m2_list_version "${3:-}") || return 1
  f20_no_connection "${4:-}" "${5:-}" || return 1
  m2_bridge_off "${6:-}" || return 1
  [ "$fa4_after" = "$fa4_before" ] || return 1
  [ "$fa4_after" -lt "$fa4_x" ] || return 1
  fa4_blist=$(m2_hex_line "${1:-}" DeviceList) || return 1
  fa4_alist=$(m2_hex_line "${2:-}" DeviceList) || return 1
  [ "$fa4_blist" = "$fa4_alist" ]
}

# f20_sealed <seal exit code> <seal standard output> <seal standard error> <hex id
# of Y> <account id>: the account was sealed through a node of X and the client
# never connected to Y.
f20_sealed() {
  [ "${1:-}" = 0 ] || return 1
  [ -n "${5:-}" ] || return 1
  printf '%s\n' "${2:-}" | grep -x -F -q -- "sealed account=$5" || return 1
  f20_no_connection "${3:-}" "${4:-}"
}

# f20_a5_ok <seal exit> <seal stdout> <seal stderr> <hex id of Y> <account id>
# <records of Y> <environment of the bridge> <hex id of X>: with the pair
# enabled, the sealed account's seal is served by a node of Y other than the
# bridge: the frozen IdentityDoc, a seal that verifies under it, an empty
# DeviceList.
f20_a5_ok() {
  f20_sealed "${1:-}" "${2:-}" "${3:-}" "${4:-}" "${5:-}" || return 1
  f20_pair_on "${7:-}" "${8:-}" "${4:-}" || return 1
  m2_hex_line "${6:-}" IdentityDoc >/dev/null || return 1
  m2_hex_line "${6:-}" Seal >/dev/null || return 1
  fa5_list=$(m2_label_line "${6:-}" DeviceList) || return 1
  [ "$fa5_list" = "DeviceList empty" ] || return 1
  fa5_verified=$(m2_label_line "${6:-}" Seal-verified) || return 1
  [ "$fa5_verified" = "Seal-verified yes" ]
}

# f20_a6_ok <seal exit> <seal stdout> <seal stderr> <hex id of Y> <account id>
# <records of Y> <environment of the bridge>: with no configuration that enables
# the pair, the second sealed account has no seal at a node of Y other than the
# bridge. The node answers for the account (its IdentityDoc line is there, so the
# silence is not a failed read) and holds `Seal none`.
f20_a6_ok() {
  f20_sealed "${1:-}" "${2:-}" "${3:-}" "${4:-}" "${5:-}" || return 1
  m2_bridge_off "${7:-}" || return 1
  m2_hex_line "${6:-}" IdentityDoc >/dev/null || return 1
  fa6_seal=$(m2_label_line "${6:-}" Seal) || return 1
  [ "$fa6_seal" = "Seal none" ]
}
