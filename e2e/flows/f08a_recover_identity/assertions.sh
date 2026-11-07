# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F08a: what the runs must show (PS-026, PS-692). Functions only, sourced by flow.sh;
# they use `pass`, `fail`, the F01 parsers and the runs of flow.sh.

# f08_files_absent <collected profile directory> <profile file>: neither the
# database nor its key file is in the directory. The directory must hold the
# profile of the account (account.db), or an empty listing would prove nothing.
f08_files_absent() {
  fa8_dir=$1; fa8_file=$2
  ck_profile_files_ok "$fa8_dir" account.db || return 1
  if [ -e "$fa8_dir/$fa8_file" ]; then return 1; fi
  if [ -e "$fa8_dir/$fa8_file.rootkey" ]; then return 1; fi
  return 0
}

# f08_check_created <run directory>: the account of step 1; sets F01_SEED_ONE and
# F08_ACCOUNT (empty when the run did not show them).
f08_check_created() {
  cc8_dir=$1
  F01_SEED_ONE=""
  F08_ACCOUNT=""
  if [ "$F01_RC" -eq 0 ]; then pass "F08: create-identity exited 0"
  else fail "F08: create-identity exited $F01_RC (stderr: $cc8_dir/stderr)"; return 0; fi
  if F01_SEED_ONE=$(f01_seed "$(cat "$cc8_dir/stdout")"); then pass "F08: the seed was shown once, as 16 numbered groups"
  else fail "F08: standard output holds no single grid of 16 seed groups"; F01_SEED_ONE=""; fi
  if F08_ACCOUNT=$(f01_account_id "$(cat "$cc8_dir/stdout")"); then pass "F08: the CLI printed the account id"
  else fail "F08: standard output has no valid account-id line"; F08_ACCOUNT=""; fi
}

# f08_check_typo: step 2.
f08_check_typo() {
  ct8_dir="$F01_DIR/run-typo"
  f08_recover run-typo "$F01_PASSWORD" "$F08_TYPO_SEED" typo.db
  if [ "$F01_RC" -ne 0 ] && grep -q -F 'the node holds no identity for this seed; nothing was created' "$ct8_dir/stderr"; then
    pass "F08: a seed with a typo is refused, naming that the node holds no identity for it (exit $F01_RC)"
  else fail "F08: the typo seed was not refused as unknown (exit $F01_RC, $ct8_dir/stderr)"; fi
  if grep -q -F 'Account found on the node' "$ct8_dir/stderr"; then fail "F08: a typo seed showed an account"
  else pass "F08: a typo seed shows no account"; fi
  if [ -s "$ct8_dir/stdout" ]; then fail "F08: a refused recovery printed on standard output ($ct8_dir/stdout)"
  else pass "F08: a refused recovery prints nothing on standard output"; fi
  if f08_collect after-typo; then
    if f08_files_absent "$F01_DIR/after-typo" typo.db; then pass "F08: the typo seed created no profile on the volume"
    else fail "F08: the volume holds a file of the typo profile, or the account's own profile is missing ($F01_DIR/after-typo)"; fi
  fi
}

# f08_check_recovered: step 3.
f08_check_recovered() {
  cr8_dir="$F01_DIR/run-recover"
  f08_recover run-recover "$F01_PASSWORD" "$F01_SEED_ONE" recovered.db
  cr8_out=$(cat "$cr8_dir/stdout")
  if [ "$F01_RC" -eq 0 ] && [ "$(f01_account_id "$cr8_out")" = "$F08_ACCOUNT" ] \
    && [ "$(f08_field "$cr8_out" device-id)" = 2 ]; then
    pass "F08: recover brought the account to a second profile as device 2"
  else fail "F08: recover did not print the account id and device-id 2 (exit $F01_RC, $cr8_dir)"; fi
  if grep -q -x -F "Account found on the node: $F08_ACCOUNT" "$cr8_dir/stderr"; then
    pass "F08: the CLI showed the account of the seed on standard error"
  else fail "F08: standard error has no 'Account found on the node: <account id>' line ($cr8_dir/stderr)"; fi
  if f08_line_before "$cr8_dir/stderr" 'Account found on the node' 'device listed and published'; then
    pass "F08: the account was shown before the device was listed"
  else fail "F08: the account line does not come before the listing line ($cr8_dir/stderr)"; fi

  f08_recover run-recover-again "$F01_PASSWORD" "$F01_SEED_ONE" recovered.db
  cr8_again="$F01_DIR/run-recover-again"
  if [ "$F01_RC" -ne 0 ] && grep -q -F 'a profile already exists at' "$cr8_again/stderr" \
    && grep -q -F 'recover --finish' "$cr8_again/stderr"; then
    pass "F08: a second recovery on the same path is refused and points to the settling flags"
  else fail "F08: a second recovery on a recovered profile was not refused as expected (exit $F01_RC, $cr8_again)"; fi
  if grep -q -F 'Account found on the node' "$cr8_again/stderr"; then fail "F08: a refused second recovery still looked up the account"
  else pass "F08: a refused second recovery asks the node nothing"; fi

  f08_probe probe-recovered recovered.db "$F01_PASSWORD
message"
  if f01_reached_the_card "$F01_DIR/probe-recovered/stderr"; then
    pass "F08: send opens the recovered profile with the password alone"
  else fail "F08: send on the recovered profile did not reach the card (exit $F01_RC, $F01_DIR/probe-recovered)"; fi
}

# f08_check_confirmed_refuses_settling: step 4.
f08_check_confirmed_refuses_settling() {
  for cs8_flag in --finish --give-up; do
    cs8_name="run-confirmed${cs8_flag#--}"
    f08_recover "$cs8_name" "$F01_PASSWORD" "$F01_SEED_ONE" recovered.db "$cs8_flag"
    if [ "$F01_RC" -ne 0 ] && grep -q -F 'the listing of this profile is confirmed already' "$F01_DIR/$cs8_name/stderr"; then
      pass "F08: $cs8_flag on a confirmed profile is refused (it is confirmed already)"
    else fail "F08: $cs8_flag on a confirmed profile was not refused as expected (exit $F01_RC, $F01_DIR/$cs8_name)"; fi
  done
  f08_probe probe-after-refused-settling recovered.db "$F01_PASSWORD
message"
  if f01_reached_the_card "$F01_DIR/probe-after-refused-settling/stderr"; then
    pass "F08: the refused settling left the confirmed profile as it was"
  else fail "F08: the confirmed profile no longer opens after a refused --finish or --give-up ($F01_DIR/probe-after-refused-settling)"; fi
}

# f08_check_finish: step 5, on the profile F08_PROFILE. The message of the stopped
# recovery is checked first, then what each way of using the profile says.
f08_check_finish() {
  if [ -z "$F08_PROFILE" ]; then return 0; fi
  cf8_profile=$F08_PROFILE
  if grep -q -F 'recover --finish' "$F08_TRY_DIR/stderr" && grep -q -F 'recover --give-up' "$F08_TRY_DIR/stderr" \
    && grep -q -F 'is unconfirmed and is kept' "$F08_TRY_DIR/stderr" \
    && grep -q -F "revokes this device's key, or another device took the device id this device chose" "$F08_TRY_DIR/stderr" \
    && ! grep -q -F 'recover again' "$F08_TRY_DIR/stderr"; then
    pass "F08: the recovery that stopped names the reason, its unconfirmed profile, --finish and --give-up, and not 'recover again'"
  else fail "F08: the message of the stopped recovery lacks the reason, the file, --finish or --give-up, or says 'recover again' ($F08_TRY_DIR/stderr)"; fi

  f08_probe probe-unconfirmed "$cf8_profile" "$F01_PASSWORD
message"
  cf8_err=$(cat "$F01_DIR/probe-unconfirmed/stderr")
  if [ "$F01_RC" -ne 0 ] && printf '%s\n' "$cf8_err" | grep -q -F 'recover --finish' \
    && printf '%s\n' "$cf8_err" | grep -q -F 'recover --give-up' \
    && ! printf '%s\n' "$cf8_err" | grep -q -F -- "$F01_MISSING_CARD"; then
    pass "F08: send on the unconfirmed profile is refused and names --finish and --give-up"
  else fail "F08: send on the unconfirmed profile was not refused as expected (exit $F01_RC, $F01_DIR/probe-unconfirmed)"; fi

  f08_recover run-unconfirmed-recover "$F01_PASSWORD" "$F01_SEED_ONE" "$cf8_profile"
  if [ "$F01_RC" -ne 0 ] && grep -q -F 'a profile already exists at' "$F01_DIR/run-unconfirmed-recover/stderr"; then
    pass "F08: a plain recovery on the unconfirmed profile is refused"
  else fail "F08: a plain recovery on the unconfirmed profile was not refused (exit $F01_RC, $F01_DIR/run-unconfirmed-recover)"; fi

  f08_recover run-finish-wrong-password "not the password" "$F01_SEED_ONE" "$cf8_profile" --finish
  if [ "$F01_RC" -ne 0 ] && grep -q -F 'password or the device key is wrong' "$F01_DIR/run-finish-wrong-password/stderr"; then
    pass "F08: --finish with a wrong password is refused"
  else fail "F08: --finish with a wrong password was not refused as expected (exit $F01_RC, $F01_DIR/run-finish-wrong-password)"; fi

  f08_recover run-finish "$F01_PASSWORD" "$F01_SEED_ONE" "$cf8_profile" --finish
  if [ "$F01_RC" -ne 0 ] && grep -q -F 'this device was not recovered' "$F01_DIR/run-finish/stderr" \
    && grep -q -F 'the profile was removed, run' "$F01_DIR/run-finish/stderr"; then
    pass "F08: --finish on a profile whose id another device took removes it and says the device was not recovered"
  else fail "F08: --finish did not end as expected (exit $F01_RC, $F01_DIR/run-finish)"; fi
  if grep -q -F "Account found on the node: $F08_ACCOUNT" "$F01_DIR/run-finish/stderr"; then
    pass "F08: --finish showed the account before it settled the profile"
  else fail "F08: --finish showed no account ($F01_DIR/run-finish/stderr)"; fi
  if f08_collect after-finish; then
    if f08_files_absent "$F01_DIR/after-finish" "$cf8_profile"; then pass "F08: the finished profile is gone from the volume"
    else fail "F08: the volume still holds a file of the finished profile ($F01_DIR/after-finish)"; fi
  fi

  f08_recover run-recover-after-finish "$F01_PASSWORD" "$F01_SEED_ONE" "$cf8_profile"
  cf8_out=$(cat "$F01_DIR/run-recover-after-finish/stdout")
  if [ "$F01_RC" -eq 0 ] && [ "$(f01_account_id "$cf8_out")" = "$F08_ACCOUNT" ] \
    && f08_field "$cf8_out" device-id >/dev/null; then
    pass "F08: a plain recovery works again on the path the finish freed"
  else fail "F08: a plain recovery on the freed path did not succeed (exit $F01_RC, $F01_DIR/run-recover-after-finish)"; fi
  f08_probe probe-recovered-again "$cf8_profile" "$F01_PASSWORD
message"
  if f01_reached_the_card "$F01_DIR/probe-recovered-again/stderr"; then
    pass "F08: send opens the profile that was recovered after the finish"
  else fail "F08: send on the profile recovered after the finish did not reach the card (exit $F01_RC, $F01_DIR/probe-recovered-again)"; fi
}

# f08_check_give_up: step 5b, on the profile F08_PROFILE.
f08_check_give_up() {
  if [ -z "$F08_PROFILE" ]; then return 0; fi
  cg8_profile=$F08_PROFILE
  f08_recover run-give-up "$F01_PASSWORD" "$F01_SEED_ONE" "$cg8_profile" --give-up
  cg8_out=$(cat "$F01_DIR/run-give-up/stdout")
  if [ "$F01_RC" -eq 0 ] && [ "$(f01_account_id "$cg8_out")" = "$F08_ACCOUNT" ] \
    && [ "$(f08_field "$cg8_out" profile-removed)" = key-revoked ]; then
    pass "F08: --give-up revoked the key and removed the profile"
  else fail "F08: --give-up did not succeed as expected (exit $F01_RC, $F01_DIR/run-give-up)"; fi
  if f08_collect after-give-up; then
    if f08_files_absent "$F01_DIR/after-give-up" "$cg8_profile"; then pass "F08: the given-up profile is gone from the volume"
    else fail "F08: the volume still holds a file of the given-up profile ($F01_DIR/after-give-up)"; fi
  fi
  f08_probe probe-given-up "$cg8_profile" "$F01_PASSWORD
message"
  if [ "$F01_RC" -ne 0 ] && grep -q -F 'no profile was found' "$F01_DIR/probe-given-up/stderr"; then
    pass "F08: send on the given-up path finds no profile"
  else fail "F08: send on the given-up path was not refused at the profile (exit $F01_RC, $F01_DIR/probe-given-up)"; fi

  f08_recover run-recover-after-give-up "$F01_PASSWORD" "$F01_SEED_ONE" "$cg8_profile"
  cg8_out=$(cat "$F01_DIR/run-recover-after-give-up/stdout")
  if [ "$F01_RC" -eq 0 ] && [ "$(f01_account_id "$cg8_out")" = "$F08_ACCOUNT" ] \
    && f08_field "$cg8_out" device-id >/dev/null; then
    pass "F08: a plain recovery works again on the given-up path"
  else fail "F08: a plain recovery on the given-up path did not succeed (exit $F01_RC, $F01_DIR/run-recover-after-give-up)"; fi
}

# f08_check_profiles <collected directory>: the files the scan reads are there.
f08_check_profiles() {
  for cp8_name in account.db recovered.db; do
    if ck_profile_files_ok "$1" "$cp8_name"; then pass "F08: the profile volume holds $cp8_name and $cp8_name.rootkey"
    else fail "F08: the profile volume lacks $cp8_name or $cp8_name.rootkey (a scan of it would prove nothing)"; fi
  done
}
