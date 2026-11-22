# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F05 (docs/flows.yaml, PS-023, spec 7.2): change the local password, driven
# through the real `pigeon-cli` in containers against a real `pigeon-node`
# container. The profile is on tier T2 (no key store is mounted: holder S7, the
# flows that run without the sidecar stay T2); the same change on a T1 profile, with
# the factor of a real Secret Service, is a step of F04.
#
# Sourced by run.sh of this directory; it needs `log`, `pass`, `fail`, `die`, `ART`,
# `ROOT`, the functions of e2e/harness/canary.sh and of F01 (parse.sh, flow.sh) and
# the shared parts of F04 (parse.sh, cli.sh, assertions.sh and scan.sh of
# e2e/flows/f04_unlock_with_factor). F01's functions name the node, the network,
# the profile volume and the capture after E2E_F01_PREFIX, which run.sh sets to the
# F05 prefix (E2E_F05_PREFIX, default pigeon-f05).
#
# What happens:
#   1. A node starts and `create-identity` makes `account.db` under password A (T2:
#      the T2 banner on standard error, kind 0x20, no locator). `unlock` with A
#      exits 0 and says password-only.
#   2. `change-password` from A to B: exit 0 and `password changed`. Pass: `unlock`
#      with A is refused with the text of a wrong password or factor, `unlock` with
#      B exits 0, and the key file holds a new wrap of the same tier.
#   3. Refusals change nothing: a wrong current password is refused, and a new
#      password that is empty is refused with its text; after both, B still opens
#      the profile and A is still refused. (A new password file that others can
#      read is refused before the profile is opened: unit test `profile::tests::
#      credentials` of the CLI; the flow gives the CLI no file.)
#   4. The canary scan of F01 and F08a: A, B and the seed are in none of the
#      profile files, the CLI's standard output and error, the node's disk and logs
#      and the captured traffic, after a control that finds a planted copy of each
#      kind (the seed is on the creation's standard output by design).

F05_EMPTY_PASSWORD_TEXT='the password is empty'

# shellcheck source=../f04_unlock_with_factor/parse.sh
. e2e/flows/f04_unlock_with_factor/parse.sh
# shellcheck source=../f04_unlock_with_factor/cli.sh
. e2e/flows/f04_unlock_with_factor/cli.sh
# shellcheck source=../f04_unlock_with_factor/assertions.sh
. e2e/flows/f04_unlock_with_factor/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh
# shellcheck source=../f04_unlock_with_factor/scan.sh
. e2e/flows/f04_unlock_with_factor/scan.sh

# The names the shared parts read: F05 has no sidecar, so no bus volume is ever
# mounted (every run says `no-bus`) and no T1 value exists to scan for.
# shellcheck disable=SC2034 # read by cli.sh and scan.sh
F04_BUS_VOLUME=""
# shellcheck disable=SC2034 # read by scan.sh
F04_ITEM_VALUE=""
# Password B, the new one of the change.
F04_NEW_PASSWORD=""

# f05_run: steps 1-3, then collects what the scan reads.
f05_run() {
  f01_enabled || return 0
  F01_DIR="$ART/f05"
  mkdir "$F01_DIR" || die "F05: cannot create $F01_DIR (a run of the same id exists? set E2E_RUN_ID)"
  F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f05.XXXXXX") || die "F05: mktemp failed (reason above)"
  F01_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  F04_NEW_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  f01_start_node

  f04_create run-create no-bus account.db
  if [ "$F01_RC" -eq 0 ] && f04_stream_has "$F01_DIR/run-create/stderr" "$F04_T2_BANNER"; then
    pass "F05: create-identity made the profile on T2 and showed the T2 banner"
  else fail "F05: create-identity did not make a T2 profile (exit $F01_RC, $F01_DIR/run-create/stderr)"; fi
  if f04_collect disk-create; then f04_check_profile_t2 F05 "$F01_DIR/disk-create" account.db; fi
  f04_cli run-unlock-before no-bus "$F01_PASSWORD
" unlock --profile /profile/account.db
  f04_check_unlocked F05 run-unlock-before "$F04_UNLOCKED_T2" "the profile unlocks with password A"

  f04_cli run-change no-bus "$F01_PASSWORD
$F04_NEW_PASSWORD
" change-password --profile /profile/account.db
  f04_check_unlocked F05 run-change "$F04_CHANGED" "change-password from A to B exits 0 and says so"
  f04_cli run-unlock-old no-bus "$F01_PASSWORD
" unlock --profile /profile/account.db
  f04_check_wrong_text F05 run-unlock-old "after the change the old password A is refused"
  f04_cli run-unlock-new no-bus "$F04_NEW_PASSWORD
" unlock --profile /profile/account.db
  f04_check_unlocked F05 run-unlock-new "$F04_UNLOCKED_T2" "after the change the new password B opens the profile"
  if f04_collect disk-after-change; then
    f04_check_profile_t2 F05 "$F01_DIR/disk-after-change" account.db
    if cmp -s "$F01_DIR/disk-create/account.db.rootkey" "$F01_DIR/disk-after-change/account.db.rootkey"; then
      fail "F05: the key file is the same after the change (no new wrap)"
    else pass "F05: the key file holds a new wrap"; fi
  fi

  f04_cli run-change-wrong no-bus "not the password
$F01_PASSWORD
" change-password --profile /profile/account.db
  f04_check_wrong_text F05 run-change-wrong "change-password with a wrong current password is refused"
  f04_cli run-change-empty no-bus "$F04_NEW_PASSWORD

" change-password --profile /profile/account.db
  f04_check_refused F05 run-change-empty "$F05_EMPTY_PASSWORD_TEXT" "change-password with an empty new password is refused with its text" "$F04_WRONG_TEXT"
  f04_cli run-unlock-final no-bus "$F04_NEW_PASSWORD
" unlock --profile /profile/account.db
  f04_check_unlocked F05 run-unlock-final "$F04_UNLOCKED_T2" "after the refused changes password B still opens the profile"
  f04_cli run-unlock-final-old no-bus "$F01_PASSWORD
" unlock --profile /profile/account.db
  f04_check_wrong_text F05 run-unlock-final-old "after the refused changes password A is still refused"

  f01_stop_capture
  mkdir -p "$F01_DIR/disk"
  docker logs "$F01_NODE" >"$F01_DIR/node.stdout" 2>"$F01_DIR/node.stderr" \
    || { cat "$F01_DIR/node.stderr" >&2; fail "F05: docker logs of the node failed"; }
  docker cp "$F01_NODE:/data" "$F01_DIR/disk/node" >"$F01_DIR/cp-node.log" 2>&1 \
    || { cat "$F01_DIR/cp-node.log" >&2; fail "F05: cannot copy /data of the node"; }
}
