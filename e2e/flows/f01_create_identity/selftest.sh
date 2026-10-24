#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the parsers of flow F01 (parse.sh).
#
#   e2e/flows/f01_create_identity/selftest.sh             must exit 0
#   e2e/flows/f01_create_identity/selftest.sh --control   planted-bug control:
#       loads parse-buggy.sh over the parsers; MUST exit 1 (some case caught a
#       bug). Exit 0 would mean the cases are too weak to see the bugs.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=parse.sh
. "$HERE/parse.sh"
CONTROL=0
if [ "${1:-}" = "--control" ]; then
  CONTROL=1
  # shellcheck source=parse-buggy.sh
  . "$HERE/parse-buggy.sh"
fi

FAILS=0
CASES=0
# expect <name> <expected exit> <expected output> <actual exit> <actual output>
expect() {
  CASES=$((CASES + 1))
  if [ "$2" != "$4" ] || [ "$3" != "$5" ]; then
    FAILS=$((FAILS + 1))
    echo "selftest: FAIL $1: expected exit $2 and '$3', got exit $4 and '$5'" >&2
  fi
}
# run <function> <args>...: sets RC and OUT.
run() {
  RC=0
  OUT=$("$@") || RC=$?
}

GRID="  1 aaaa   2 bbbb   3 cccc   4 dddd
  5 eeee   6 ffff   7 gggg   8 hhhh
  9 iiii  10 jjjj  11 kkkk  12 llll
 13 mmmm  14 nnnn  15 oooo  16 pppp"
SEED=aaaabbbbccccddddeeeeffffgggghhhhiiiijjjjkkkkllllmmmmnnnnoooopppp
ID=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

run f01_seed "$GRID"
expect "the seed is the sixteen groups in order" 0 "$SEED" "$RC" "$OUT"

run f01_seed "$GRID
$GRID"
expect "a seed shown twice is refused" 1 "" "$RC" "$OUT"

run f01_seed "$(printf '%s\n' "$GRID" | sed '4d')"
expect "a missing line of groups is refused" 1 "" "$RC" "$OUT"

run f01_seed ""
expect "no output has no seed" 1 "" "$RC" "$OUT"

run f01_seed "$(printf '%s\n' "$GRID" | sed 's/ 16 pppp/ 15 pppp/')"
expect "a repeated number is refused" 1 "" "$RC" "$OUT"

run f01_seed "$(printf '%s\n' "$GRID" | sed 's/aaaa/aaAa/')"
expect "a group with a capital is no group" 1 "" "$RC" "$OUT"

run f01_spaced_seed "$SEED"
expect "the spaced form of the seed" 0 "aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk llll mmmm nnnn oooo pppp" "$RC" "$OUT"

QUESTION="Type group 7 of the seed (the block numbered 7 above) and press Enter: "
run f01_asked_group "$QUESTION"
expect "the asked group" 0 7 "$RC" "$OUT"

run f01_asked_group "Type group 3 of the seed (x) and press Enter: 
That is not the group asked for.
$QUESTION"
expect "the last question wins after a wrong answer" 0 7 "$RC" "$OUT"

run f01_asked_group "no question here"
expect "no question" 1 "" "$RC" "$OUT"

run f01_asked_group "Type group 17 of the seed"
expect "a group above 16 is refused" 1 "" "$RC" "$OUT"

run f01_asked_group "Type group 0 of the seed"
expect "group 0 is refused" 1 "" "$RC" "$OUT"

run f01_answer "$GRID" "$QUESTION"
expect "the answer is the asked group" 0 gggg "$RC" "$OUT"

run f01_answer "" "$QUESTION"
expect "no grid, no answer" 1 "" "$RC" "$OUT"

run f01_account_id "$GRID
account-id $ID"
expect "the account id" 0 "$ID" "$RC" "$OUT"

run f01_account_id "account-id 0123"
expect "a short account id is refused" 1 "" "$RC" "$OUT"

run f01_account_id "account-id $(printf '%s' "$ID" | tr 'a-f' 'A-F')"
expect "an upper-case account id is refused" 1 "" "$RC" "$OUT"

run f01_account_id "account-id $ID
account-id $ID"
expect "two account lines are refused" 1 "" "$RC" "$OUT"

run f01_account_id "account-id $ID extra"
expect "an account line with more words is refused" 1 "" "$RC" "$OUT"

LOGGED="2026-10-24T05:00:00Z  INFO pigeon_cli::commands: identity published and read back account_id=$ID one_time_prekeys=100"
run f01_published_prekeys "$LOGGED"
expect "the stored prekeys" 0 100 "$RC" "$OUT"

run f01_published_prekeys "2026-10-24T05:00:00Z  INFO pigeon_cli::commands: some other line one_time_prekeys=100"
expect "a count on another line does not count" 1 "" "$RC" "$OUT"

run f01_published_prekeys ""
expect "no log, no count" 1 "" "$RC" "$OUT"

run f01_logged_account "$LOGGED"
expect "the logged account id" 0 "$ID" "$RC" "$OUT"

if [ "$CASES" -lt 20 ]; then
  echo "selftest: only $CASES cases ran" >&2
  exit 2
fi
if [ "$FAILS" -gt 0 ]; then
  echo "selftest: $FAILS of $CASES cases failed (control=$CONTROL)" >&2
  exit 1
fi
echo "selftest: $CASES cases passed (control=$CONTROL)"
