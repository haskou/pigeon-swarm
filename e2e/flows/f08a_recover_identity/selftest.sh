#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the pure functions of flow F08a (parse.sh): each has a
# case that must pass and cases that must be refused, so a function that accepts
# everything is caught.
#
#   e2e/flows/f08a_recover_identity/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=parse.sh
. "$HERE/parse.sh"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f08-selftest.XXXXXX") || { echo "selftest: mktemp failed (reason above)" >&2; exit 2; }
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

SEED=0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr

run f08_typo_seed "$SEED"
expect "typo changes the last character" 0 "${SEED%?}0" "$RC" "$OUT"
run f08_typo_seed "${SEED%?}0"
expect "typo of a seed that ends in 0 uses 1" 0 "${SEED%?}1" "$RC" "$OUT"
run f08_typo_seed "$SEED"
CASES=$((CASES + 1))
if [ "${#OUT}" -ne 64 ] || [ "$OUT" = "$SEED" ]; then
  FAILS=$((FAILS + 1))
  echo "selftest: FAIL typo keeps the length and differs from the seed" >&2
fi
run f08_typo_seed ""
expect "typo of an empty seed is refused" 1 "" "$RC" "$OUT"

printf 'first\nAccount found on the node: abc\nmiddle\ndevice listed\ndevice listed again\n' >"$WORK/ordered"
run f08_line_before "$WORK/ordered" "Account found on the node" "device listed"
expect "the account line comes before the listing line" 0 "" "$RC" "$OUT"
run f08_line_before "$WORK/ordered" "device listed" "Account found on the node"
expect "the reverse order is refused" 1 "" "$RC" "$OUT"
run f08_line_before "$WORK/ordered" "Account found on the node" "Account found on the node"
expect "the same line is not before itself" 1 "" "$RC" "$OUT"
run f08_line_before "$WORK/ordered" "Account found on the node" "never printed"
expect "a missing second line is refused" 1 "" "$RC" "$OUT"
run f08_line_before "$WORK/ordered" "never printed" "device listed"
expect "a missing first line is refused" 1 "" "$RC" "$OUT"
: >"$WORK/empty"
run f08_line_before "$WORK/empty" "a" "b"
expect "an empty file is refused" 1 "" "$RC" "$OUT"

run f08_field "account-id ab
device-list-version 4" device-list-version
expect "a field is read" 0 "4" "$RC" "$OUT"
run f08_field "account-id ab" device-list-version
expect "a missing field is refused" 1 "" "$RC" "$OUT"
run f08_field "profile-removed key-revoked
profile-removed nothing-was-sent" profile-removed
expect "a repeated field is refused" 1 "" "$RC" "$OUT"
run f08_field "profile-removed key-revoked extra" profile-removed
expect "a line of three words is not a field" 1 "" "$RC" "$OUT"
run f08_field "" profile-removed
expect "no text is refused" 1 "" "$RC" "$OUT"

if [ "$FAILS" -gt 0 ]; then
  echo "selftest: $FAILS of $CASES cases failed" >&2
  exit 1
fi
echo "selftest: $CASES cases passed" >&2
