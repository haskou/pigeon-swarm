# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Pure functions of flow F01 (docs/flows.yaml): the parsers of what
# `pigeon-cli create-identity` writes. Sourced by flow.sh and by selftest.sh;
# nothing here talks to Docker, so selftest.sh proves with fixed inputs that
# each one fails on the silent-pass cases (and parse-buggy.sh plants a bug in
# each). POSIX sh and awk only.
#
# What the CLI writes (crates/cli/src/create.rs, docs/guide/cli.md):
#   standard output  the seed as 16 numbered groups of four characters, four
#                    groups a line ("  1 abcd   2 efgh ..."), then, after the
#                    publication, one line "account-id <64 hex digits>"
#   standard error   the instructions, the question "Type group <n> of the
#                    seed (...) and press Enter: " and the log lines

# f01_groups <stdout text>: one line "<number> <group>" for every seed group on
# a grid line: eight fields, the odd ones numbers, the even ones four
# characters of [0-9a-z]. Nothing else counts as a group.
f01_groups() {
  printf '%s\n' "${1:-}" | awk '
    NF == 8 {
      for (i = 1; i <= 8; i += 2) {
        if ($i !~ /^[0-9]+$/ || length($(i + 1)) != 4 || $(i + 1) !~ /^[0-9a-z]+$/) next_line = 1
      }
      if (!next_line) { for (i = 1; i <= 8; i += 2) print $i, $(i + 1) }
      next_line = 0
    }'
}

# f01_seed <stdout text>: the 64 characters of the seed, the groups 1 to 16 in
# order. Exit 1 unless exactly one grid is there: sixteen groups, numbered 1 to
# 16, each once (a second grid, a missing group or a repeated number fails).
f01_seed() {
  f01_groups "${1:-}" | awk '
    { if ($1 < 1 || $1 > 16 || ($1 in seen)) bad = 1; seen[$1] = $2; count++ }
    END {
      if (bad || count != 16) exit 1
      for (n = 1; n <= 16; n++) printf "%s", seen[n]
      printf "\n"
    }'
}

# f01_spaced_seed <seed>: the seed in groups of four joined by one space, the
# way a log line that printed it group by group would show it.
f01_spaced_seed() {
  printf '%s\n' "${1:-}" | awk '{ for (i = 1; i <= length($0); i += 4) printf "%s%s", (i > 1 ? " " : ""), substr($0, i, 4); printf "\n" }'
}

# f01_asked_group <stderr text>: the number (1 to 16) in the last question
# "Type group <n> of the seed". Exit 1 when there is no such question or the
# number is out of range.
f01_asked_group() {
  f01_n=$(printf '%s\n' "${1:-}" | awk '
    index($0, "Type group ") {
      line = substr($0, index($0, "Type group ") + 11)
      split(line, parts, " ")
      last = parts[1]
    }
    END { print last }')
  case "$f01_n" in ""|*[!0-9]*) return 1 ;; esac
  if [ "$f01_n" -lt 1 ] || [ "$f01_n" -gt 16 ]; then return 1; fi
  printf '%s\n' "$f01_n"
}

# f01_answer <stdout text> <stderr text>: the four characters of the group that
# the last question asked for. Exit 1 when the question or the group is missing.
f01_answer() {
  f01_asked=$(f01_asked_group "${2:-}") || return 1
  f01_text=$(f01_groups "${1:-}" | awk -v n="$f01_asked" '$1 == n { print $2 }')
  [ -n "$f01_text" ] || return 1
  printf '%s\n' "$f01_text"
}

# f01_account_id <stdout text>: the account id of the line
# "account-id <64 lowercase hex digits>", which must be a line of its own.
# Exit 1 for no such line, a short or long id, upper case, or two such lines.
f01_account_id() {
  f01_ids=$(printf '%s\n' "${1:-}" | awk '$1 == "account-id" && NF == 2 { print $2 }')
  case "$f01_ids" in
    *"
"*) return 1 ;;
  esac
  [ "${#f01_ids}" -eq 64 ] || return 1
  case "$f01_ids" in *[!0-9a-f]*) return 1 ;; esac
  printf '%s\n' "$f01_ids"
}

# f01_published_prekeys <stderr text>: the number of one-time prekeys the node
# stored, from the log line "identity published and read back ...
# one_time_prekeys=<n>". Exit 1 when the line is missing.
f01_published_prekeys() {
  f01_count=$(printf '%s\n' "${1:-}" | awk '
    index($0, "identity published and read back") {
      for (i = 1; i <= NF; i++) if (index($i, "one_time_prekeys=") == 1) print substr($i, 18)
    }')
  case "$f01_count" in ""|*[!0-9]*) return 1 ;; esac
  printf '%s\n' "$f01_count"
}

# f01_logged_account <stderr text>: the account id of the same log line.
f01_logged_account() {
  printf '%s\n' "${1:-}" | awk '
    index($0, "identity published and read back") {
      for (i = 1; i <= NF; i++) if (index($i, "account_id=") == 1) print substr($i, 12)
    }'
}
