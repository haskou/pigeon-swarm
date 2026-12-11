# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The planted-bug control of selftest.sh: four checks of contract.sh and two
# helpers of helpers.sh, each replaced by a plausible but wrong one. Sourced after contract.sh by
# `selftest.sh --control`. PLANTED names every bug; selftest.sh must catch each
# one BY NAME, with a case of the group of that name. Add a bug here and its
# group there together: selftest.sh refuses a planted bug that has no group.

export PLANTED="m2_is_red m2_surface_has m2_nr1_check m2_dr1_check m2_counter m2_dry"

# Bug: every run is red, so a setup failure, a passed flow and a bare usage
# error all count as a named red point.
m2_is_red() {
  return 0
}

# Bug: a substring match, so `send` is found inside `resend`.
m2_surface_has() {
  case "${1:-}" in
    *"${2:-}"*) return 0 ;;
  esac
  return 1
}

# Bug: the glob skips the underscore directories, which are the only ones that
# hold a red runner, so a red run.sh is never found.
m2_nr1_check() {
  m2n1_dir=${1:-}
  if [ ! -d "$m2n1_dir" ]; then echo "m2_nr1_check: '$m2n1_dir' is not a directory" >&2; return 2; fi
  m2n1_bad=0
  for m2n1_file in "$m2n1_dir"/[!_]*/run.sh; do
    if [ ! -e "$m2n1_file" ]; then continue; fi
    echo "NR1: $m2n1_file" >&2
    m2n1_bad=1
  done
  return "$m2n1_bad"
}

# Bug: runs every dry selftest but ignores its exit code, so a failing dry case
# never fails the check.
m2_dr1_check() {
  m2d1_dir=${1:-}
  if [ ! -d "$m2d1_dir" ]; then echo "m2_dr1_check: '$m2d1_dir' is not a directory" >&2; return 2; fi
  for m2d1_file in "$m2d1_dir"/_f*/selftest.sh; do
    if [ ! -e "$m2d1_file" ]; then continue; fi
    "$m2d1_file" >&2 || true
  done
  return 0
}

# Bug (helpers.sh): the token is found as a substring of a line, so a name that
# only ends like the token, a token twice and a leading zero all read a number.
m2_counter() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v name="${2:-}" '
    index($0, name "=") { value = substr($0, index($0, name "=") + length(name) + 1); found = 1 }
    END { if (!found) exit 1; print value }'
}

# Bug (helpers.sh): the dry-case runner counts a case but ignores the exit code
# of the function, so a wrong expectation is never reported.
m2_dry() {
  M2_DRY_CASES=$((M2_DRY_CASES + 1))
  shift 2
  "$@" >/dev/null 2>&1 || true
}
