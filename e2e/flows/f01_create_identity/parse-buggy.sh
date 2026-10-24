# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The planted-bug control of selftest.sh: the parsers of parse.sh, each
# replaced by a plausible but wrong one. Sourced after parse.sh by
# `selftest.sh --control`; every bug must be caught by at least one case.

# Bug: accepts any run of numbered groups, so a second grid (a seed that was
# shown twice) or a missing group passes.
f01_seed() {
  f01_groups "${1:-}" | awk '{ printf "%s", $2 } END { printf "\n" }'
}

# Bug: takes the first question instead of the last, so after a wrong answer the
# flow answers a seed that no longer exists.
f01_asked_group() {
  printf '%s\n' "${1:-}" | awk 'index($0, "Type group ") { split(substr($0, index($0, "Type group ") + 11), p, " "); print p[1]; exit }'
}

# Bug: a short id is good enough, and upper case too.
f01_account_id() {
  printf '%s\n' "${1:-}" | awk '$1 == "account-id" { print $2; exit }'
}

# Bug: any line with the count passes, published or not.
f01_published_prekeys() {
  printf '%s\n' "${1:-}" | awk '{ for (i = 1; i <= NF; i++) if (index($i, "one_time_prekeys=") == 1) print substr($i, 18) }'
}
