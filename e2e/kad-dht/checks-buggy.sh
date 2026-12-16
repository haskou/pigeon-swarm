# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Planted-bug control of checks.sh, sourced ONLY by `selftest.sh --control` after
# checks.sh: each function replaces its counterpart with a deliberately buggy
# matcher (a substring match, a count instead of the names, no FAIL scan). The
# control runs the same cases and must fail for every planted bug.

# Exported because selftest.sh, which sources this file, reads it.
export PLANTED="healthcmd putcheck control"

# matches any healthcheck that mentions the binary
ck_dht_healthcmd_ok() {
  case "${1:-}" in
    *kad-dht*) return 0 ;;
    *) return 1 ;;
  esac
}

# counts the PASS lines and ignores a FAIL line, a missing name or a reorder
ck_dht_putcheck_ok() {
  pb_pass=$(printf '%s\n' "${1:-}" | grep -c '^PUT-CHECK PASS ')
  [ "$pb_pass" -ge 1 ]
}

# looks only at the last line
ck_dht_control_ok() {
  printf '%s\n' "${1:-}" | tail -n 1 | grep -q '^PUT-CHECK CONTROL ok: '
}
