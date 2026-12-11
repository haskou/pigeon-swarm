# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F19: the assertions A1 to A6 as pure functions. Each takes exit codes and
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
# any command that talks to a node of a network prints on standard error the
# whole line `connected network=<hex id>`, and the seal command prints on
# standard output the whole line `sealed account=<64 hex>`.

# f19_connected <standard error> <network hex id>: the whole line `connected network=<id>` is there.
f19_connected() {
  [ -n "${2:-}" ] || return 1
  printf '%s\n' "${1:-}" | grep -x -F -q -- "connected network=$2"
}

# f19_a1_ok <records through the node of Y> <records through the node of X> <environment of the node of Y>:
# control. The newer DeviceList is in X and the node of Y still holds an older
# version, with no node configuration that enables the bridge.
f19_a1_ok() {
  fa1_y=$(m2_list_version "${1:-}") || return 1
  fa1_x=$(m2_list_version "${2:-}") || return 1
  m2_bridge_off "${3:-}" || return 1
  [ "$fa1_y" -lt "$fa1_x" ]
}

# f19_a2_ok <exit code> <standard error> <network hex id of Y>: the device
# connected to a node of Y with no other action: the run ended without error and
# said it connected to that network.
f19_a2_ok() {
  [ "${1:-}" = 0 ] || return 1
  f19_connected "${2:-}" "${3:-}"
}

# f19_a3_ok <records through the node of Y> <records through the node of X>: the
# node of Y now holds the newer version: the same version number and the same
# DeviceList bytes as the node of X.
f19_a3_ok() {
  fa3_y=$(m2_list_version "${1:-}") || return 1
  fa3_x=$(m2_list_version "${2:-}") || return 1
  [ "$fa3_y" = "$fa3_x" ] || return 1
  fa3_ylist=$(m2_hex_line "${1:-}" DeviceList) || return 1
  fa3_xlist=$(m2_hex_line "${2:-}" DeviceList) || return 1
  [ "$fa3_ylist" = "$fa3_xlist" ]
}

# f19_a4_ok <exit code> <standard output> <account id>: seal control. With the
# node of Y stopped, the account was sealed through a node of X by the seal command.
f19_a4_ok() {
  [ "${1:-}" = 0 ] || return 1
  [ -n "${3:-}" ] || return 1
  printf '%s\n' "${2:-}" | grep -x -F -q -- "sealed account=$3"
}

# f19_a5_ok <exit code> <standard error> <network hex id of Y> <environment of the node of Y>:
# the node of Y is up again and the sealing device connected to it with no other
# action, the bridge still disabled.
f19_a5_ok() {
  f19_a2_ok "${1:-}" "${2:-}" "${3:-}" || return 1
  m2_bridge_off "${4:-}"
}

# f19_a6_ok <records of the sealed account through the node of Y>: the node of Y
# answers with the frozen IdentityDoc and a seal that verifies under it, and with
# an empty DeviceList record.
f19_a6_ok() {
  m2_hex_line "${1:-}" IdentityDoc >/dev/null || return 1
  m2_hex_line "${1:-}" Seal >/dev/null || return 1
  fa6_list=$(m2_label_line "${1:-}" DeviceList) || return 1
  [ "$fa6_list" = "DeviceList empty" ] || return 1
  fa6_verified=$(m2_label_line "${1:-}" Seal-verified) || return 1
  [ "$fa6_verified" = "Seal-verified yes" ]
}
