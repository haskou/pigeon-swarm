# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F02: the assertions A1 to A3 as pure functions. Each takes the exit code
# and the captured text of one CLI run and returns 0 (holds) or 1 (violated);
# none talks to Docker, so selftest.sh proves each one with a planted input that
# must pass and one that must fail. Sourced by flow.sh. POSIX sh only.
#
# The texts are the CLI's own today (crates/cli): standard output of
# `create-identity` and `recover` holds the whole line `account-id <64 hex>`
# (and `device-id <n>` for `recover`), standard error of `recover` the whole line
# `Account found on the node: <64 hex>`, and a node that refuses the first
# IdentityDoc ends the run with the typed refusal named `RegistrationClosed`
# (the Debug name of REGISTRATION_CLOSED, as the refusal of F01 names
# `NetworkNotListed`).

# f02_word_in <text> <word>: the word occurs in the text as a whole word (a
# letter, digit or underscore next to it makes it part of another word).
f02_word_in() {
  printf '%s\n' "${1:-}" | LC_ALL=C grep -E -q -- "(^|[^A-Za-z0-9_])${2:-}([^A-Za-z0-9_]|\$)"
}

# f02_a1_ok <exit code> <standard error>: the node whose owner turned `allow new
# identities` off refused the first IdentityDoc with the typed refusal: the run
# failed, and the error names RegistrationClosed (not a generic error, not
# silence, not another typed refusal).
f02_a1_ok() {
  case "${1:-}" in ""|*[!0-9]*|0) return 1 ;; esac
  f02_word_in "${2:-}" RegistrationClosed
}

# f02_a2_ok <exit code> <standard output>: the identity was created on another
# node of the same network: the run exited 0 and printed its account id.
f02_a2_ok() {
  [ "${1:-}" = 0 ] || return 1
  f01_account_id "${2:-}" >/dev/null
}

# f02_a3_ok <exit code> <standard output> <standard error> <account id>: the
# client entered the first node and it served the identity: the recovery of the
# seed there exited 0, found the account on the node and printed the same account id.
f02_a3_ok() {
  [ "${1:-}" = 0 ] || return 1
  fa3_id=$(f01_account_id "${2:-}") || return 1
  [ "$fa3_id" = "${4:-}" ] || return 1
  printf '%s\n' "${3:-}" | grep -x -F -q -- "Account found on the node: $fa3_id"
}
