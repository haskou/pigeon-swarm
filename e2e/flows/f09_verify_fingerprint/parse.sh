# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F09: the pure, docker-free functions of the flow (PS-1243). Sourced by
# run.sh and by selftest.sh; functions only. The parsers of F01 (f01_seed,
# f01_account_id, f01_asked_group, f01_answer) are used as they are.

# f09_number_ok <text>: the text is one line of 12 groups of 5 digits, one
# space between the groups (the safety number as `add-contact` prints it).
f09_number_ok() {
  case "${1:-}" in
    *"
"*) return 1 ;;
  esac
  printf '%s\n' "${1:-}" | grep -q -x -E '[0-9]{5}( [0-9]{5}){11}'
}

# f09_bare_number <number>: the 60 digits without the spaces. Exit 1 unless the
# number is one that f09_number_ok accepts.
f09_bare_number() {
  f09_number_ok "${1:-}" || return 1
  printf '%s\n' "$1" | tr -d ' '
}

# f09_flip_last_digit <number>: the number with its last digit replaced by the
# next digit (9 wraps to 0), so it still looks like a number and is another one.
# Exit 1 unless the number is one that f09_number_ok accepts.
f09_flip_last_digit() {
  f09_number_ok "${1:-}" || return 1
  ffl_head=${1%?}
  ffl_last=${1#"$ffl_head"}
  ffl_next=$(( (ffl_last + 1) % 10 ))
  printf '%s%s\n' "$ffl_head" "$ffl_next"
}

# f09_added_state <stdout text>: the standard output of a successful
# `add-contact`: exactly the two lines `contact added: <state>` and
# `safety number: <number>`. Prints the state; exit 1 for anything else.
f09_added_state() {
  fas_out=${1:-}
  [ "$(printf '%s\n' "$fas_out" | wc -l | tr -d ' ')" -eq 2 ] || return 1
  fas_number=$(printf '%s\n' "$fas_out" | sed -n '2p')
  case "$fas_number" in 'safety number: '*) ;; *) return 1 ;; esac
  f09_number_ok "${fas_number#safety number: }" || return 1
  fas_first=$(printf '%s\n' "$fas_out" | sed -n '1p')
  case "$fas_first" in 'contact added: '*) ;; *) return 1 ;; esac
  fas_state=${fas_first#contact added: }
  [ -n "$fas_state" ] || return 1
  printf '%s\n' "$fas_state"
}

# f09_added_number <stdout text>: the number of the same output (f09_added_state
# decides whether it is one).
f09_added_number() {
  f09_added_state "${1:-}" >/dev/null || return 1
  printf '%s\n' "$1" | sed -n '2p' | sed 's/^safety number: //'
}

# f09_account_line <stdout text> <prefix>: the whole standard output is the one
# line `<prefix> <64 lower-case hex digits>`. Prints the digits; exit 1 for
# anything else (a second line included).
f09_account_line() {
  fal_out=${1:-}
  [ "$(printf '%s\n' "$fal_out" | wc -l | tr -d ' ')" -eq 1 ] || return 1
  case "$fal_out" in "$2 "*) ;; *) return 1 ;; esac
  fal_hex=${fal_out#"$2 "}
  [ "${#fal_hex}" -eq 64 ] || return 1
  case "$fal_hex" in *[!0-9a-f]*) return 1 ;; esac
  printf '%s\n' "$fal_hex"
}

# f09_count_in <file> <fixed text>: how many lines of the file hold the text.
f09_count_in() {
  fci_n=$(grep -c -F -- "$2" "$1") || fci_n=0
  printf '%s\n' "$fci_n"
}

# f09_same_text <actual> <expected>: the two texts are equal, a final newline
# apart.
f09_same_text() {
  [ "${1:-}" = "${2:-}" ]
}
