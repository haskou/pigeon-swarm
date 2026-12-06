#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the pure functions of flow F09 (parse.sh): each has a
# case that must pass and cases that must be refused, so a function that accepts
# everything is caught.
#
#   e2e/flows/f09_verify_fingerprint/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=parse.sh
. "$HERE/parse.sh"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f09-selftest.XXXXXX") || { echo "selftest: mktemp failed (reason above)" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT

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

NUMBER="12345 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890"
BARE=123456789012345678901234567890123456789012345678901234567890
HEX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

run f09_number_ok "$NUMBER"
expect "a number of 12 groups is accepted" 0 "" "$RC" "$OUT"
run f09_number_ok "$BARE"
expect "the bare digits are not the spaced form" 1 "" "$RC" "$OUT"
run f09_number_ok "${NUMBER%?}"
expect "a short last group is refused" 1 "" "$RC" "$OUT"
run f09_number_ok "$NUMBER 12345"
expect "a thirteenth group is refused" 1 "" "$RC" "$OUT"
run f09_number_ok "12345  67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890"
expect "a double space is refused" 1 "" "$RC" "$OUT"
run f09_number_ok "$NUMBER
$NUMBER"
expect "two lines are refused" 1 "" "$RC" "$OUT"
run f09_number_ok "1234a 67890 12345 67890 12345 67890 12345 67890 12345 67890 12345 67890"
expect "a letter is refused" 1 "" "$RC" "$OUT"
run f09_number_ok ""
expect "no text is refused" 1 "" "$RC" "$OUT"

run f09_bare_number "$NUMBER"
expect "the bare number drops the spaces" 0 "$BARE" "$RC" "$OUT"
run f09_bare_number "$BARE"
expect "the bare number of a bare number is refused" 1 "" "$RC" "$OUT"

run f09_flip_last_digit "$NUMBER"
expect "the last digit moves up" 0 "${NUMBER%?}1" "$RC" "$OUT"
run f09_flip_last_digit "${NUMBER%?}9"
expect "9 wraps to 0" 0 "${NUMBER%?}0" "$RC" "$OUT"
run f09_flip_last_digit "$BARE"
expect "a flip of a bare number is refused" 1 "" "$RC" "$OUT"

ADDED="contact added: unverified
safety number: $NUMBER"
run f09_added_state "$ADDED"
expect "the state of an add-contact output" 0 "unverified" "$RC" "$OUT"
run f09_added_state "contact added: verified, identity changed
safety number: $NUMBER"
expect "a state with a comma is read whole" 0 "verified, identity changed" "$RC" "$OUT"
run f09_added_state "contact added: unverified"
expect "an output without the number is refused" 1 "" "$RC" "$OUT"
run f09_added_state "$ADDED
extra line"
expect "a third line is refused" 1 "" "$RC" "$OUT"
run f09_added_state "contact added: 
safety number: $NUMBER"
expect "an empty state is refused" 1 "" "$RC" "$OUT"
run f09_added_state "contact added: unverified
safety number: 12345"
expect "a short number is refused" 1 "" "$RC" "$OUT"
run f09_added_state "contact verified: unverified
safety number: $NUMBER"
expect "another first line is refused" 1 "" "$RC" "$OUT"
run f09_added_number "$ADDED"
expect "the number of an add-contact output" 0 "$NUMBER" "$RC" "$OUT"
run f09_added_number "contact added: unverified"
expect "the number of a refused output is refused" 1 "" "$RC" "$OUT"

run f09_account_line "contact verified: account $HEX" "contact verified: account"
expect "an account line is read" 0 "$HEX" "$RC" "$OUT"
run f09_account_line "contact verified: account $HEX
more" "contact verified: account"
expect "an account line with another line is refused" 1 "" "$RC" "$OUT"
run f09_account_line "contact verified: account ${HEX%?}" "contact verified: account"
expect "a short account is refused" 1 "" "$RC" "$OUT"
run f09_account_line "contact verified: account ${HEX%?}G" "contact verified: account"
expect "a non-hex account is refused" 1 "" "$RC" "$OUT"
run f09_account_line "contact reconfirmed: account $HEX" "contact verified: account"
expect "another prefix is refused" 1 "" "$RC" "$OUT"
run f09_account_line "" "contact verified: account"
expect "no text is refused" 1 "" "$RC" "$OUT"

printf 'one warning here\nnothing\nwarning: again warning\n' >"$WORK/lines"
run f09_count_in "$WORK/lines" "warning"
expect "lines that hold the text are counted" 0 "2" "$RC" "$OUT"
run f09_count_in "$WORK/lines" "absent"
expect "no line is a count of zero" 0 "0" "$RC" "$OUT"

run f09_same_text "a
b" "a
b"
expect "equal texts" 0 "" "$RC" "$OUT"
run f09_same_text "a" "a "
expect "texts that differ by a space" 1 "" "$RC" "$OUT"

if [ "$FAILS" -gt 0 ]; then
  echo "selftest: $FAILS of $CASES cases failed" >&2
  exit 1
fi
echo "selftest: $CASES cases passed" >&2
