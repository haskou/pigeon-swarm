#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the checks of the e2e Kademlia server (checks.sh): each
# check passes its good input and fails every silent-pass case.
#
#   e2e/kad-dht/selftest.sh            exit 0 = every case behaves, 1 = a case is wrong
#   e2e/kad-dht/selftest.sh --control  the same cases against the planted-bug matchers of
#                                      checks-buggy.sh; exit 1 = every planted bug was
#                                      caught (the expected result), 0 = inert, 3 = a bug
#                                      slipped through, 2 = setup
#
# e2e/harness/run.sh runs both before it starts a container.
set -u
HERE=$(cd "$(dirname "$0")" && pwd -P)
CONTROL=0
case "${1:-}" in
  "") ;;
  --control) CONTROL=1 ;;
  *) echo "usage: selftest.sh [--control]" >&2; exit 64 ;;
esac
# shellcheck source=identity.sh
. "$HERE/identity.sh"
# shellcheck source=checks.sh
. "$HERE/checks.sh"
if [ "$CONTROL" = 1 ]; then
  # shellcheck source=checks-buggy.sh
  . "$HERE/checks-buggy.sh" || { echo "selftest: cannot load checks-buggy.sh" >&2; exit 2; }
fi

PASSED=0
BAD=0
G=""
USED=""
for g in healthcmd putcheck control; do eval "WRONG_$g=0"; done
grp() { G=$1; USED="$USED $1"; }
bad() {
  BAD=$((BAD + 1))
  if [ "$CONTROL" = 1 ]; then eval "WRONG_$G=\$((WRONG_$G + 1))"; else echo "selftest: FAIL $1" >&2; fi
}
expect_ok() { n=$1; shift; if "$@"; then PASSED=$((PASSED + 1)); else bad "$n: expected pass, got fail"; fi; }
expect_fail() { n=$1; shift; if "$@"; then bad "$n: expected fail, got pass (silent pass)"; else PASSED=$((PASSED + 1)); fi; }
nl='
'

# putcheck_output [<case> <case>...]: the stdout of put-check with those cases printed as FAIL.
putcheck_output() {
  po_fail=" $* "
  po_out=""
  for po_case in $DHT_PUTCHECK_CASES; do
    case "$po_fail" in
      *" $po_case "*) po_out="${po_out}PUT-CHECK FAIL $po_case: stored=true, want false$nl" ;;
      *) po_out="${po_out}PUT-CHECK PASS $po_case$nl" ;;
    esac
  done
  printf '%sPUT-CHECK DONE 10' "$po_out"
}
GOOD=$(putcheck_output)

grp healthcmd
expect_ok   "healthcmd exec form"  ck_dht_healthcmd_ok '["CMD","/usr/local/bin/kad-dht","health"]'
expect_fail "healthcmd empty"      ck_dht_healthcmd_ok ""
expect_fail "healthcmd null"       ck_dht_healthcmd_ok "null"
expect_fail "healthcmd NONE"       ck_dht_healthcmd_ok '["NONE"]'
expect_fail "healthcmd shell form" ck_dht_healthcmd_ok '["CMD-SHELL","/usr/local/bin/kad-dht health"]'
expect_fail "healthcmd node health" ck_dht_healthcmd_ok '["CMD","/usr/local/bin/pigeon-node","health"]'
expect_fail "healthcmd serve"      ck_dht_healthcmd_ok '["CMD","/usr/local/bin/kad-dht","serve"]'
expect_fail "healthcmd extra arg"  ck_dht_healthcmd_ok '["CMD","/usr/local/bin/kad-dht","health","-x"]'

grp putcheck
expect_ok   "putcheck all cases"     ck_dht_putcheck_ok "$GOOD"
expect_fail "putcheck empty"         ck_dht_putcheck_ok ""
expect_fail "putcheck raw refused FAIL" ck_dht_putcheck_ok "$(putcheck_output raw-key-refused)"
expect_fail "putcheck 10241 FAIL"    ck_dht_putcheck_ok "$(putcheck_output ipns-10241-refused)"
expect_fail "putcheck pk FAIL"       ck_dht_putcheck_ok "$(putcheck_output pk-accepted)"
expect_fail "putcheck no DONE"       ck_dht_putcheck_ok "$(printf '%s\n' "$GOOD" | sed '$d')"
expect_fail "putcheck wrong DONE"    ck_dht_putcheck_ok "$(printf '%s\n' "$GOOD" | sed 's/DONE 10/DONE 9/')"
expect_fail "putcheck case missing"  ck_dht_putcheck_ok "$(printf '%s\n' "$GOOD" | grep -v 'raw-key-refused')"
expect_fail "putcheck case repeated" ck_dht_putcheck_ok "$(printf 'PUT-CHECK PASS raw-key-refused\n%s' "$GOOD")"
expect_fail "putcheck extra line"    ck_dht_putcheck_ok "${GOOD}${nl}something else"
expect_fail "putcheck unknown case"  ck_dht_putcheck_ok "$(printf '%s\n' "$GOOD" | sed 's/PASS pk-read-back/PASS pk-readback/')"
expect_fail "putcheck reordered"     ck_dht_putcheck_ok "$(printf '%s\n' "$GOOD" | awk 'NR == 1 { first = $0; next } NR == 2 { print; print first; next } { print }')"

grp control
# shellcheck disable=SC2086 # the list of case names is split into words on purpose
CONTROL_GOOD="$(putcheck_output $DHT_CONTROL_FAILS)${nl}PUT-CHECK CONTROL ok: a server that accepts everything fails the 6 refusal cases and passes the others"
CONTROL_GOOD=$(printf '%s\n' "$CONTROL_GOOD" | grep -v '^PUT-CHECK DONE')
expect_ok   "control good"            ck_dht_control_ok "$CONTROL_GOOD"
expect_fail "control empty"           ck_dht_control_ok ""
expect_fail "control no ok line"      ck_dht_control_ok "$(printf '%s\n' "$CONTROL_GOOD" | sed '$d')"
expect_fail "control a refusal passed" ck_dht_control_ok "$(printf '%s\n' "$CONTROL_GOOD" | sed 's/FAIL raw-key-refused: .*/PASS raw-key-refused/')"
expect_fail "control a twin failed"   ck_dht_control_ok "$(printf '%s\n' "$CONTROL_GOOD" | sed 's/PASS pk-accepted/FAIL pk-accepted: x/')"
expect_fail "control case missing"    ck_dht_control_ok "$(printf '%s\n' "$CONTROL_GOOD" | grep -v 'pk-read-back')"
expect_fail "control ok line not last" ck_dht_control_ok "$(printf '%s\n' "$CONTROL_GOOD" | awk 'NR == 1 { first = $0; next } { rows[NR] = $0; last = NR } END { print rows[last]; for (i = 2; i < last; i++) print rows[i]; print first }')"
expect_fail "control no failure at all" ck_dht_control_ok "$(putcheck_output)${nl}PUT-CHECK CONTROL ok: x"
expect_fail "control extra line"      ck_dht_control_ok "${CONTROL_GOOD}${nl}more"

if [ "$CONTROL" = 0 ]; then
  if [ "$BAD" -ne 0 ]; then echo "selftest: $BAD wrong case(s), $PASSED ok" >&2; exit 1; fi
  echo "selftest: PASS $PASSED cases in 3 groups" >&2
  exit 0
fi

missed=""
caught=0
for g in $PLANTED; do
  eval "w=\$WRONG_$g"
  # shellcheck disable=SC2154 # w is set by the eval on the line above
  if [ "$w" -gt 0 ]; then caught=$((caught + 1)); echo "selftest: control: bug in $g caught by $w case(s)" >&2
  else missed="$missed $g"; echo "selftest: control: bug in $g NOT caught by any case" >&2; fi
done
if [ -n "$missed" ]; then echo "selftest: control FAILED TO CATCH:$missed (cases too weak)" >&2; exit 3; fi
if [ "$BAD" -eq 0 ]; then echo "selftest: control: no case failed with buggy matchers (control is inert)" >&2; exit 0; fi
echo "selftest: control: all $caught planted bugs caught ($BAD wrong cases); this failure is the expected result" >&2
exit 1
