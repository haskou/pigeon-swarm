# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F04 (docs/flows.yaml, PS-023, spec 7.2): unlock a profile with the password
# and the factor, and a wrong factor fails, driven through the real `pigeon-cli`
# in containers against a real `pigeon-node` container, with the factor in a REAL
# Secret Service: `dbus-daemon` and `gnome-keyring-daemon` in a sidecar container
# (e2e/secret-service), reached by the CLI through a unix socket on a named
# volume. The distroless CLI image is the one every flow uses; no keyring is
# faked anywhere (ADR 0008 section 2.3 rule 5 (d), holder SL-HOLD-PS959 S1 to S7).
#
# Sourced by run.sh of this directory; it needs `log`, `pass`, `fail`, `die`, `ART`,
# `ROOT`, the functions of e2e/harness/canary.sh and of F01 (parse.sh, flow.sh) and
# F05's shared parts (parse.sh, cli.sh, sidecar.sh, assertions.sh and scan.sh of this
# directory). F01's functions name the node, the network, the profile volume and
# the capture after E2E_F01_PREFIX, which run.sh sets to the F04 prefix
# (E2E_F04_PREFIX, default pigeon-f04); the sidecar's names follow it.
#
# What happens:
#   1. The sidecar starts (its keyring unlocked by a random login password that
#      never leaves it), then the node. `create-identity` runs with the bus socket
#      mounted read-only and DBUS_SESSION_BUS_ADDRESS unset. Pass (S4, the positive
#      T1 assertion, without which a broken sidecar would give T2 and a green flow):
#      exit 0, the T1 notice on standard error and no T2 banner, `t1.db.locator-10`
#      present, kind 0x10 in `t1.db.rootkey`, the oracle holds one item and finds it
#      by the account attribute the locator names.
#   2. `unlock` with the password: exit 0 and the T1 line. Without the bus a T1
#      profile does not open with the password alone: the retry text, no fallback.
#   3. A wrong password: the one text of a wrong password or factor.
#   4. A wrong factor (S5): the oracle overwrites the item. `unlock` ends with the
#      text of a wrong password or factor and not the retry text; the profile opens
#      again once the oracle restores the value, which it first read.
#   5. `change-password` on the T1 profile: the old password is refused, the new one
#      opens it, the key file is still kind 0x10, the locator is byte for byte the
#      same and the keyring holds one item (the factor is the same).
#   6. A profile made without the sidecar (S7): T2 banner, kind 0x20, no locator,
#      `unlock` says password-only.
#   7. A locked keyring (last, the sidecar keeps no login password): `unlock` ends
#      with the retry text and changes no file; `create-identity` for a new profile
#      shows no seed, writes no file and says the retry text.
#   1b. The S3 re-probe (probe.sh): a container with the flags of a CLI run (the same
#      function the runs use) sees the bus socket and nothing of the sidecar (no
#      process, no process root with the keyring home, no other environment), and a
#      planted control with the sidecar's pid namespace shared must see it. Every CLI run
#      is also inspected before its removal: private pid and ipc, mounts only the profile
#      and the bus read-only.
#   8. The canary scan of F01 and F08a, extended (S6): the passwords, the seed and
#      the T1 value (read through the oracle, raw and in hex) are in none of the
#      profile files, the CLI's standard output and error, the node's disk and logs
#      and the captured traffic, after a control that finds a planted copy of each
#      kind (the seed is on the creation's standard output by design).

# The names of the sidecar, after the F01 prefix (set by run.sh).
F04_SIDECAR="$F01_PREFIX-keyring"
F04_BUS_VOLUME="$F01_PREFIX-bus"
F04_KEYRING_VOLUME="$F01_PREFIX-keyring-home"
F04_SIDECAR_IMAGE="${E2E_KEYRING_IMAGE:-pigeon-e2e-secret-service:e2e}"
# The new password of the change (step 5), the item the profile's locator names, its
# object path in the keyring and its value as 64 hex digits.
F04_NEW_PASSWORD=""
F04_ITEM_NAME=""
F04_ITEM_PATH=""
F04_ITEM_VALUE=""

# shellcheck source=parse.sh
. e2e/flows/f04_unlock_with_factor/parse.sh
# shellcheck source=cli.sh
. e2e/flows/f04_unlock_with_factor/cli.sh
# shellcheck source=sidecar.sh
. e2e/flows/f04_unlock_with_factor/sidecar.sh
# shellcheck source=probe.sh
. e2e/flows/f04_unlock_with_factor/probe.sh
# shellcheck source=assertions.sh
. e2e/flows/f04_unlock_with_factor/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh
# shellcheck source=scan.sh
. e2e/flows/f04_unlock_with_factor/scan.sh

# f04_check_created_on_t1 <name> <directory>: the positive T1 assertion (S4) on the
# creation run <name> whose profile volume was collected to <directory>. Sets
# F04_ITEM_NAME, F04_ITEM_PATH and F04_ITEM_VALUE.
f04_check_created_on_t1() {
  c14_name=$1; c14_dir=$2
  if [ "$F01_RC" -eq 0 ]; then pass "F04: create-identity with the key store exited 0"
  else fail "F04: create-identity with the key store exited $F01_RC ($F01_DIR/$c14_name/stderr)"; return 0; fi
  if f04_stream_has "$F01_DIR/$c14_name/stderr" "$F04_T1_NOTICE" \
    && f04_stream_lacks "$F01_DIR/$c14_name/stderr" "$F04_T2_BANNER"; then
    pass "F04: the T1 notice is on standard error and the T2 banner is not"
  else fail "F04: standard error lacks the T1 notice or shows the T2 banner ($F01_DIR/$c14_name/stderr)"; fi
  if [ -s "$c14_dir/t1.db.rootkey" ] && [ "$(f04_key_file_kind "$c14_dir/t1.db.rootkey")" = 10 ]; then
    pass "F04: the key file of t1.db names kind 0x10 (T1)"
  else fail "F04: the key file of t1.db does not name kind 0x10: the profile is not on T1 ($c14_dir)"; fi
  if F04_ITEM_NAME=$(f04_locator_name "$c14_dir/t1.db.locator-10"); then
    pass "F04: t1.db.locator-10 is present and names one item"
  else fail "F04: t1.db.locator-10 is missing or not a locator of kind 0x10 ($c14_dir)"; F04_ITEM_NAME=""; return 0; fi
  if c14_count=$(f04_single_number "$(f04_oracle count)") && [ "$c14_count" = 1 ]; then
    pass "F04: the oracle counts one item of the application in the keyring"
  else fail "F04: the oracle does not count exactly one item of the application (counted '${c14_count:-?}')"; fi
  if F04_ITEM_PATH=$(f04_item_path "$(f04_oracle search "$F04_ITEM_NAME")"); then
    pass "F04: the oracle finds one unlocked item by the account attribute the locator names"
  else fail "F04: the oracle finds no single unlocked item for the locator's name"; F04_ITEM_PATH=""; return 0; fi
  if F04_ITEM_VALUE=$(f04_item_value "$(f04_oracle read "$F04_ITEM_PATH")"); then
    pass "F04: the item holds a 32-byte value (read through the oracle for the canary)"
  else fail "F04: the oracle could not read a 32-byte value from the item"; F04_ITEM_VALUE=""; fi
}

# f04_step_wrong_factor: S5. The oracle overwrites the item; the unlock ends with
# the text of a wrong password or factor, and the profile opens again once the
# value is restored.
f04_step_wrong_factor() {
  if [ -z "$F04_ITEM_PATH" ] || [ -z "$F04_ITEM_VALUE" ]; then
    fail "F04: the item or its value is unknown, the wrong factor cannot be tried"
    return 0
  fi
  sw4_other=$(f04_other_value "$F04_ITEM_VALUE") || die "F04: cannot make another value"
  f04_oracle overwrite "$F04_ITEM_PATH" "$sw4_other" || die "F04: the oracle could not overwrite the item"
  f04_cli run-unlock-wrong-factor bus "$F01_PASSWORD
" unlock --profile /profile/t1.db
  f04_check_wrong_text F04 run-unlock-wrong-factor "a replaced factor is refused with the text of a wrong password or factor, not the retry text"
  f04_oracle overwrite "$F04_ITEM_PATH" "$F04_ITEM_VALUE" || die "F04: the oracle could not restore the item"
  f04_cli run-unlock-restored bus "$F01_PASSWORD
" unlock --profile /profile/t1.db
  f04_check_unlocked F04 run-unlock-restored "$F04_UNLOCKED_T1" "the profile opens again once the factor is restored"
}

# f04_step_change_password: the T1 profile changes its password (flow F05 on T1).
f04_step_change_password() {
  sc4_dir="$F01_DIR/disk-after-change"
  f04_cli run-change bus "$F01_PASSWORD
$F04_NEW_PASSWORD
" change-password --profile /profile/t1.db
  f04_check_unlocked F04 run-change "$F04_CHANGED" "change-password on the T1 profile exits 0 and says so"
  if f04_collect disk-after-change; then
    f04_check_same_files F04 "$F01_DIR/disk-create" "$sc4_dir" t1.db.locator-10
    if [ "$(f04_key_file_kind "$sc4_dir/t1.db.rootkey")" = 10 ]; then pass "F04: the key file is still kind 0x10 after the change"
    else fail "F04: the key file is not kind 0x10 after the change ($sc4_dir)"; fi
    if cmp -s "$F01_DIR/disk-create/t1.db.rootkey" "$sc4_dir/t1.db.rootkey"; then fail "F04: the key file is the same after the change (no new wrap)"
    else pass "F04: the key file holds a new wrap"; fi
  fi
  if sc4_count=$(f04_single_number "$(f04_oracle count)") && [ "$sc4_count" = 1 ]; then
    pass "F04: the keyring still holds one item after the change (the factor is the same)"
  else fail "F04: the keyring holds '${sc4_count:-?}' items after the change, expected 1"; fi
  f04_cli run-unlock-old bus "$F01_PASSWORD
" unlock --profile /profile/t1.db
  f04_check_wrong_text F04 run-unlock-old "after the change the old password is refused"
  f04_cli run-unlock-new bus "$F04_NEW_PASSWORD
" unlock --profile /profile/t1.db
  f04_check_unlocked F04 run-unlock-new "$F04_UNLOCKED_T1" "after the change the new password opens the T1 profile"
}

# f04_step_without_the_sidecar: S7. A profile made with no bus is T2, and a T1
# profile does not open without the bus.
f04_step_without_the_sidecar() {
  f04_create run-create-t2 no-bus plain.db
  if [ "$F01_RC" -eq 0 ] && f04_stream_has "$F01_DIR/run-create-t2/stderr" "$F04_T2_BANNER" \
    && f04_stream_lacks "$F01_DIR/run-create-t2/stderr" "$F04_T1_NOTICE"; then
    pass "F04: without the sidecar create-identity makes a T2 profile and shows the T2 banner (S7)"
  else fail "F04: create-identity without the sidecar did not end on T2 with the banner (exit $F01_RC, $F01_DIR/run-create-t2/stderr)"; fi
  if f04_collect disk-t2; then f04_check_profile_t2 F04 "$F01_DIR/disk-t2" plain.db; fi
  f04_cli run-unlock-t2 no-bus "$F01_PASSWORD
" unlock --profile /profile/plain.db
  f04_check_unlocked F04 run-unlock-t2 "$F04_UNLOCKED_T2" "a T2 profile unlocks with the password alone and says password-only"
  f04_cli run-unlock-no-bus no-bus "$F04_NEW_PASSWORD
" unlock --profile /profile/t1.db
  f04_check_refused F04 run-unlock-no-bus "$F04_RETRY_TEXT" "a T1 profile does not open without the key store: the retry text, no fallback to the password alone" "$F04_RESTORE_TEXT"
}

# f04_step_locked: a locked keyring, last (the sidecar keeps no login password to
# unlock it again).
f04_step_locked() {
  f04_oracle lock || die "F04: the oracle could not lock the keyring"
  f04_cli run-unlock-locked bus "$F04_NEW_PASSWORD
" unlock --profile /profile/t1.db
  f04_check_refused F04 run-unlock-locked "$F04_RETRY_TEXT" "a locked keyring ends with the retry text" "$F04_WRONG_TEXT" "$F04_RESTORE_TEXT"
  f04_cli run-create-locked bus "$F01_PASSWORD
" create-identity --profile /profile/locked.db --node "$F01_ADDR" --network "$F01_SERVED_HEX" --allow-non-terminal-seed-output
  f04_check_refused F04 run-create-locked "$F04_RETRY_TEXT" "a locked keyring stops create-identity before a seed is shown (nothing on standard output)" "$F04_WRONG_TEXT" "$F04_RESTORE_TEXT"
  if f04_collect disk-final; then
    f04_check_same_files F04 "$F01_DIR/disk-after-change" "$F01_DIR/disk-final" t1.db.rootkey t1.db.locator-10
    if [ ! -e "$F01_DIR/disk-final/locked.db" ] && [ ! -e "$F01_DIR/disk-final/locked.db.rootkey" ] && [ ! -e "$F01_DIR/disk-final/locked.db.locator-10" ]; then
      pass "F04: the refused creation wrote no file"
    else fail "F04: the refused creation left a file of locked.db ($F01_DIR/disk-final)"; fi
  fi
}

# f04_run: steps 1-7, then collects what the scan reads.
f04_run() {
  f01_enabled || return 0
  F01_DIR="$ART/f04"
  mkdir "$F01_DIR" || die "F04: cannot create $F01_DIR (a run of the same id exists? set E2E_RUN_ID)"
  F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f04.XXXXXX") || die "F04: mktemp failed (reason above)"
  F01_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  F04_NEW_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  f04_start_sidecar
  f01_start_node

  f04_create run-create bus t1.db
  if f04_collect disk-create; then f04_check_created_on_t1 run-create "$F01_DIR/disk-create"; fi
  f04_step_isolation
  f04_step_isolation_control
  f04_cli run-unlock bus "$F01_PASSWORD
" unlock --profile /profile/t1.db
  f04_check_unlocked F04 run-unlock "$F04_UNLOCKED_T1" "unlock with the password and the factor exits 0 and says os-keychain"
  f04_cli run-unlock-wrong-password bus "not the password
" unlock --profile /profile/t1.db
  f04_check_wrong_text F04 run-unlock-wrong-password "a wrong password is refused with the text of a wrong password or factor"
  f04_step_wrong_factor
  f04_step_change_password
  f04_step_without_the_sidecar
  f04_step_locked

  f01_stop_capture
  mkdir -p "$F01_DIR/disk"
  docker logs "$F01_NODE" >"$F01_DIR/node.stdout" 2>"$F01_DIR/node.stderr" \
    || { cat "$F01_DIR/node.stderr" >&2; fail "F04: docker logs of the node failed"; }
  docker cp "$F01_NODE:/data" "$F01_DIR/disk/node" >"$F01_DIR/cp-node.log" 2>&1 \
    || { cat "$F01_DIR/cp-node.log" >&2; fail "F04: cannot copy /data of the node"; }
}
