# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F08a: the pure, docker-free functions of the flow (PS-026, PS-692). Sourced by
# run.sh and by selftest.sh; functions only. The parsers of the CLI output that F01
# already has (f01_seed, f01_account_id, f01_asked_group, f01_answer) are used
# as they are.

# f08_typo_seed <seed>: the seed with its last character swapped for another
# character of the seed alphabet (`0` for anything but `0`, `1` for `0`): still
# 64 characters of the alphabet, so it parses and derives the account of another
# seed, which no node holds. Exit 1 for an empty seed.
f08_typo_seed() {
  [ -n "${1:-}" ] || return 1
  ft_head=${1%?}
  ft_last=${1#"$ft_head"}
  if [ "$ft_last" = 0 ]; then ft_new=1; else ft_new=0; fi
  printf '%s%s\n' "$ft_head" "$ft_new"
}

# f08_line_before <file> <first> <second>: the fixed text <first> is on a line of
# the file, <second> is on a later one (the first line of each counts). Exit 1
# when either is missing or <second> comes first or on the same line.
f08_line_before() {
  fl_first=$(grep -n -F -m 1 -- "$2" "$1" | cut -d: -f1) || return 1
  fl_second=$(grep -n -F -m 1 -- "$3" "$1" | cut -d: -f1) || return 1
  [ -n "$fl_first" ] || return 1
  [ -n "$fl_second" ] || return 1
  [ "$fl_first" -lt "$fl_second" ]
}

# f08_field <stdout text> <key>: the value of the line "<key> <value>" (two
# words, a line of its own). Exit 1 for no such line or for more than one.
f08_field() {
  ff_values=$(printf '%s\n' "${1:-}" | awk -v key="$2" '$1 == key && NF == 2 { print $2 }')
  case "$ff_values" in
    "") return 1 ;;
    *"
"*) return 1 ;;
  esac
  printf '%s\n' "$ff_values"
}
