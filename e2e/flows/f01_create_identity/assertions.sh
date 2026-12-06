# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F01, assertions on the runs of steps 2-4 (see the head of flow.sh):
# what a successful, a refused, a password-only and a recovered run must show.
# Sourced by flow.sh; functions only. Needs the variables and helpers of
# flow.sh, the parsers of parse.sh, `pass` and `fail`.

# f01_check_created <directory>: the assertions of the successful run; sets
# F01_SEED (64 characters) and F01_CHECKED (80, with the check letters).
f01_check_created() {
  cc_dir=$1
  cc_out=$(cat "$cc_dir/stdout")
  cc_err=$(cat "$cc_dir/stderr")
  if [ "$F01_RC" -eq 0 ]; then pass "F01: create-identity exited 0"
  else fail "F01: create-identity exited $F01_RC (stderr: $cc_dir/stderr)"; return 0; fi
  # shellcheck disable=SC2034 # F01_SEED is read by f01_run in flow.sh
  if F01_SEED=$(f01_seed "$cc_out"); then pass "F01: the seed was shown once, as 16 numbered groups"
  else fail "F01: standard output holds no single grid of 16 seed groups"; F01_SEED=""; fi
  # shellcheck disable=SC2034 # F01_CHECKED is read by f01_run in flow.sh
  if F01_CHECKED=$(f01_checked_seed "$cc_out"); then pass "F01: every group of the seed was shown with its check letter"
  else fail "F01: standard output holds no single grid of 16 groups with check letters"; F01_CHECKED=""; fi
  if cc_id=$(f01_account_id "$cc_out"); then pass "F01: the CLI printed the account id"
  else fail "F01: standard output has no valid account-id line"; cc_id=""; fi
  F01_ACCOUNT_ONE=$cc_id
  if cc_count=$(f01_published_prekeys "$cc_err"); then
    if [ "$cc_count" -eq 100 ]; then pass "F01: the node stored 100 one-time prekeys"
    else fail "F01: the node stored $cc_count one-time prekeys, expected 100"; fi
  else fail "F01: the CLI log has no 'identity published and read back' line"; fi
  if [ -n "$cc_id" ]; then
    if [ "$(f01_logged_account "$cc_err")" = "$cc_id" ]; then pass "F01: the logged account id is the printed one"
    else fail "F01: the account id in the log differs from the printed one"; fi
  fi
}

# f01_check_refused <directory>: the second run is refused for its network.
f01_check_refused() {
  cr_dir=$1
  if [ "$F01_RC" -ne 0 ] && [ "$F01_RC" -ne 255 ]; then pass "F01: a network the node does not serve is refused (exit $F01_RC)"
  else fail "F01: the run for an unserved network exited $F01_RC, expected a refusal"; fi
  if grep -q 'NetworkNotListed' "$cr_dir/stderr"; then pass "F01: the refusal names NetworkNotListed"
  else fail "F01: the refusal does not name NetworkNotListed ($cr_dir/stderr)"; fi
  if f01_account_id "$(cat "$cr_dir/stdout")" >/dev/null; then fail "F01: a refused run still printed an account id"
  else pass "F01: a refused run prints no account id"; fi
}

# f01_reached_the_card <stderr file>: the run got past the profile to the
# missing card.
f01_reached_the_card() {
  [ "$F01_RC" -ne 0 ] && grep -q -F -- "$F01_MISSING_CARD" "$1"
}

# f01_check_password_only: the first profile opens with the password alone.
# Needs the second run's seed, shown as a line that must not be read as a seed.
f01_check_password_only() {
  if [ -z "$F01_SEED_TWO" ]; then
    fail "F01: a seed could not be read from standard output, the seed-line check cannot run"
    return 0
  fi
  f01_probe "$F01_DIR/probe-password-only" public.db "$F01_PASSWORD
message"
  if f01_reached_the_card "$F01_DIR/probe-password-only/stderr"; then
    pass "F01: send opens the profile with the password alone (no seed line) and reaches the card"
  else fail "F01: send with the password alone did not reach the card (exit $F01_RC, stderr: $F01_DIR/probe-password-only/stderr)"; fi

  f01_probe "$F01_DIR/probe-wrong-password" public.db "not the password
message"
  cb_err=$(cat "$F01_DIR/probe-wrong-password/stderr")
  if [ "$F01_RC" -ne 0 ] && printf '%s\n' "$cb_err" | grep -q 'password or the device key is wrong' \
    && ! printf '%s\n' "$cb_err" | grep -q -F -- "$F01_MISSING_CARD"; then
    pass "F01: a wrong password is refused before the card is read"
  else fail "F01: a wrong password was not refused at the profile (exit $F01_RC, stderr: $F01_DIR/probe-wrong-password/stderr)"; fi

  f01_probe "$F01_DIR/probe-extra-line" public.db "$F01_PASSWORD
$F01_SEED_TWO
message"
  cb_err=$(cat "$F01_DIR/probe-extra-line/stderr")
  if f01_reached_the_card "$F01_DIR/probe-extra-line/stderr" && ! printf '%s\n' "$cb_err" | grep -q 'another account'; then
    pass "F01: a line shaped like another account's seed is message bytes, not a seed (the run reaches the card)"
  else fail "F01: a seed-shaped second line changed the run (exit $F01_RC, stderr: $F01_DIR/probe-extra-line/stderr)"; fi

  f01_probe "$F01_DIR/probe-absent" absent.db "$F01_PASSWORD
message"
  cb_err=$(cat "$F01_DIR/probe-absent/stderr")
  if [ "$F01_RC" -ne 0 ] && printf '%s\n' "$cb_err" | grep -q 'no profile was found' \
    && ! printf '%s\n' "$cb_err" | grep -q -F -- "$F01_MISSING_CARD"; then
    pass "F01: send on a path without a profile is refused at the profile"
  else fail "F01: send on a path without a profile was not refused (exit $F01_RC, stderr: $F01_DIR/probe-absent/stderr)"; fi
}

# f01_check_recovered: `recover` of the first account onto a second profile.
f01_check_recovered() {
  if [ -z "$F01_SEED_ONE" ] || [ -z "$F01_ACCOUNT_ONE" ]; then
    fail "F01: the first run's seed or account id is missing, the recovery cannot run"
    return 0
  fi
  if [ -z "$F01_CHECKED_ONE" ]; then
    fail "F01: the first run's seed with its check letters is missing, the recovery cannot run"
    return 0
  fi
  # The seed as it was written down: with its check letters.
  f01_recover "$F01_DIR/run-recover" recovered.db "$F01_CHECKED_ONE"
  cr_out=$(cat "$F01_DIR/run-recover/stdout")
  if [ "$F01_RC" -eq 0 ] && [ "$(f01_account_id "$cr_out")" = "$F01_ACCOUNT_ONE" ] \
    && printf '%s\n' "$cr_out" | grep -q '^device-id 2$'; then
    pass "F01: recover brought the account to a second profile as device 2"
  else fail "F01: recover did not print the first account id and device-id 2 (exit $F01_RC, $F01_DIR/run-recover)"; fi

  f01_check_substitution_refused
  f01_recover "$F01_DIR/run-recover-again" recovered.db "$F01_SEED_ONE"
  if [ "$F01_RC" -ne 0 ] && grep -q 'a profile already exists' "$F01_DIR/run-recover-again/stderr"; then
    pass "F01: a second recovery on the same path is refused"
  else fail "F01: a second recovery on a recovered profile was not refused (exit $F01_RC, $F01_DIR/run-recover-again)"; fi

  f01_probe "$F01_DIR/probe-recovered" recovered.db "$F01_PASSWORD
message"
  if f01_reached_the_card "$F01_DIR/probe-recovered/stderr"; then
    pass "F01: send opens the recovered profile with the password alone"
  else fail "F01: send on the recovered profile did not reach the card (exit $F01_RC, $F01_DIR/probe-recovered)"; fi
}

# f01_check_substitution_refused: a seed with one wrong character in group 7 is
# refused by its check letter, naming the group, before any node is asked: no
# account id, and no profile (f01_check_profiles looks for its files). Sets
# F01_SUBSTITUTED, a canary of the scan.
f01_check_substitution_refused() {
  F01_SUBSTITUTED=$(f01_with_a_substitution "$F01_CHECKED_ONE" 7) || F01_SUBSTITUTED=""
  f01_recover "$F01_DIR/run-recover-substituted" substituted.db "$F01_SUBSTITUTED"
  if [ "$F01_RC" -eq 0 ]; then
    fail "F01: a substituted seed was not refused (exit 0, $F01_DIR/run-recover-substituted)"
  elif ! grep -q 'the check letter does not match in the seed groups 7 (counted from 1)' "$F01_DIR/run-recover-substituted/stderr"; then
    fail "F01: the refusal of a substituted seed does not name group 7 (exit $F01_RC, $F01_DIR/run-recover-substituted/stderr)"
  elif f01_account_id "$(cat "$F01_DIR/run-recover-substituted/stdout")" >/dev/null; then
    fail "F01: a refused substituted seed still printed an account id ($F01_DIR/run-recover-substituted/stdout)"
  else
    pass "F01: a seed with a wrong character is refused by its check letter and names group 7"
  fi
}

# f01_check_profiles <directory>: both runs and the recovery left a profile
# (two files with content), so the scan of the profile files reads something;
# the refused recovery of step 4b left no file at all.
f01_check_profiles() {
  for cp_name in public.db other.db recovered.db; do
    if ck_profile_files_ok "$1" "$cp_name"; then pass "F01: the profile volume holds $cp_name and $cp_name.rootkey"
    else fail "F01: the profile volume lacks $cp_name or $cp_name.rootkey (a scan of it would prove nothing)"; fi
  done
  cp_left=$(find "$1" -name 'substituted.db*') \
    || { fail "F01: cannot list the collected profile volume $1 (reason above)"; return 0; }
  if [ -z "$cp_left" ]; then pass "F01: the refused substituted seed left no profile file on the volume"
  else fail "F01: the refused substituted seed left files on the volume: $(printf '%s' "$cp_left" | tr '\n' ' ')"; fi
}
