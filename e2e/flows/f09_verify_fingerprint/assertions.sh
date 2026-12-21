# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F09: the cases E1 to E4 of flow.sh. Functions only,
# sourced by flow.sh; they use `pass`, `fail`, the F01 and F09 parsers and the
# runners of flow.sh. The texts below are the cli's own and are fixed here on
# purpose: when the cli wording changes, this flow fails until it is updated.

F09_WRONG='the typed number is not the safety number of this contact'
F09_BLOCKED='the identity of this verified contact changed; reconfirm its safety number to send'
F09_REFUSE_VERIFY='reconfirm it instead of verifying it'
# The receiver fetches the list of alice, a contact it holds, when her message opens, so the sender
# is confirmed as alice's device, an account other than the expected account B.
F09_MISMATCH='sender mismatch: the message does not come from the account of the expected card'
F09_NOT_MARKED='is not marked as changed'
# shellcheck disable=SC2016 # the backticks are text of the warning, not a command
F09_WARNING='warning: the identity of this contact changed and its safety number was never verified; compare the number with the contact over a channel you trust, then run `reconfirm`'
F09_NOTE='the identity key material of this contact changed and its safety number did not: the number you compared is the one shown before'
# The cards the runs write and read, as the containers see them.
F09_CARD_ALICE=/share/alice.card
F09_CARD_BOB=/share/bob.card
F09_CARD_CAROL=/share/carol.card
F09_CARD_B=/share/B.card
# The numbers (spaced form) and the account B, set by the cases.
F09_N_AB=""; F09_N_AC=""; F09_N_NEW=""; F09_ACCOUNT_B=""

# f09_stdout <run> / f09_stderr <run>: the text of that stream of the run.
f09_stdout() { cat "$F01_DIR/$1/stdout"; }
f09_stderr() { cat "$F01_DIR/$1/stderr"; }

# f09_stderr_has <run> <text>: the standard error of the run holds the text.
f09_stderr_has() { grep -q -F -- "$2" "$F01_DIR/$1/stderr"; }

# f09_silent_stdout <run>: nothing was printed on standard output.
f09_silent_stdout() { [ ! -s "$F01_DIR/$1/stdout" ]; }

# f09_rc_is <code>: the last run exited with that code.
f09_rc_is() { [ "$F01_RC" -eq "$1" ]; }

# f09_check_created <who>: the account of one `create-identity` run: it exited 0,
# showed one seed grid and printed its account id. Keeps the seed, its forms (for
# the canary scan) and, for alice, the account id.
f09_check_created() {
  cc9_who=$1; cc9_dir="$F01_DIR/run-create-$cc9_who"
  cc9_seed=""; cc9_account=""
  if f09_rc_is 0; then pass "F09: create-identity of $cc9_who exited 0"
  else fail "F09: create-identity of $cc9_who exited $F01_RC ($cc9_dir/stderr)"; return 0; fi
  if cc9_seed=$(f01_seed "$(cat "$cc9_dir/stdout")"); then pass "F09: the seed of $cc9_who was shown once, as 16 numbered groups"
  else fail "F09: the standard output of $cc9_who holds no single grid of 16 seed groups"; cc9_seed=""; fi
  if cc9_account=$(f01_account_id "$(cat "$cc9_dir/stdout")"); then pass "F09: the cli printed the account id of $cc9_who"
  else fail "F09: the standard output of $cc9_who has no valid account-id line"; cc9_account=""; fi
  cc9_forms=$(f01_seed_forms "$(cat "$cc9_dir/stdout")") || cc9_forms=""
  F09_FORMS="$F09_FORMS$cc9_forms
"
  # shellcheck disable=SC2034 # the seeds of bob and carol are read by f09_run in flow.sh and by the scan
  case "$cc9_who" in
    alice) F09_SEED_ALICE=$cc9_seed; F09_ACCOUNT_A=$cc9_account ;;
    bob) F09_SEED_BOB=$cc9_seed ;;
    carol) F09_SEED_CAROL=$cc9_seed ;;
  esac
}

# f09_check_profiles <collected directory>: the files the scan reads are there.
f09_check_profiles() {
  for cp9_who in alice bob carol; do
    if ck_profile_files_ok "$1" "$cp9_who.db"; then pass "F09: the profile volume holds $cp9_who.db and $cp9_who.db.rootkey"
    else fail "F09: the profile volume lacks $cp9_who.db or its key file (a scan of it would prove nothing)"; fi
  done
}

# f09_check_added <run> <state>: the last run is an `add-contact` that exited 0
# and printed exactly the two lines of the state <state> and a safety number.
# Sets F09_NUM to the number (empty on failure) and keeps it for the scan.
f09_check_added() {
  ca9_run=$1; F09_NUM=""
  if f09_rc_is 0 && [ "$(f09_added_state "$(f09_stdout "$ca9_run")")" = "$2" ]; then
    F09_NUM=$(f09_added_number "$(f09_stdout "$ca9_run")")
    f09_note_number "$F09_NUM"
    pass "F09: $ca9_run printed 'contact added: $2' and the safety number"
  else fail "F09: $ca9_run did not print exactly 'contact added: $2' and a number (exit $F01_RC, $F01_DIR/$ca9_run)"; fi
}

# f09_check_refused <run> <text>: the last run exited 1, printed nothing on
# standard output and said <text> on standard error.
f09_check_refused() {
  cr9_run=$1
  if f09_rc_is 1 && f09_silent_stdout "$cr9_run" && f09_stderr_has "$cr9_run" "$2"; then
    pass "F09: $cr9_run was refused with '$2' and printed nothing on standard output"
  else fail "F09: $cr9_run was not refused as expected (exit $F01_RC, $F01_DIR/$cr9_run)"; fi
}

# f09_check_matches <run>: the last run is a receive that exited 0 and said
# exactly `payload matches`.
f09_check_matches() {
  if f09_rc_is 0 && f09_same_text "$(f09_stdout "$1")" "payload matches"; then pass "F09: $1 received the message of the expected sender (payload matches)"
  else fail "F09: $1 did not print 'payload matches' (exit $F01_RC, $F01_DIR/$1)"; fi
}

# f09_message <sender> <recipient> <run prefix>: <sender> sends a new message to
# the card of <recipient>, which receives it and checks the sender. Both runs
# must succeed; the send run is <prefix>-send and the receive run <prefix>-recv.
f09_message() {
  f09_msg
  f09_send "$1" "$3-send" "/share/$2.card" "$F09_MSG"
  if f09_rc_is 0; then pass "F09: $3-send: $1 sent a message to $2 (exit 0)"
  else fail "F09: $3-send: $1 did not deliver to $2 (exit $F01_RC, $F01_DIR/$3-send/stderr)"; return 0; fi
  f09_receive "$2" "$3-recv" "/share/$1.card" "$F09_MSG"
  f09_check_matches "$3-recv"
}

# f09_case_e1: the three accounts add each other and exchange messages; bob
# verifies alice by typing the number, carol does not.
f09_case_e1() {
  for e19_who in alice bob carol; do
    f09_card "$e19_who" "card-$e19_who" "/share/$e19_who.card"
    if f09_stderr_has "card-$e19_who" 'contact card written'; then pass "F09 E1: $e19_who wrote its contact card"
    else fail "F09 E1: $e19_who wrote no contact card ($F01_DIR/card-$e19_who/stderr)"; fi
  done
  f09_add bob add-bob-alice "$F09_CARD_ALICE"
  f09_check_added add-bob-alice unverified; F09_N_AB=$F09_NUM
  f09_add carol add-carol-alice "$F09_CARD_ALICE"
  f09_check_added add-carol-alice unverified; F09_N_AC=$F09_NUM
  f09_add alice add-alice-bob "$F09_CARD_BOB"
  f09_check_added add-alice-bob unverified; e19_alice_bob=$F09_NUM
  f09_add alice add-alice-carol "$F09_CARD_CAROL"
  f09_check_added add-alice-carol unverified; e19_alice_carol=$F09_NUM
  if [ -n "$F09_N_AB" ] && [ "$F09_N_AB" = "$e19_alice_bob" ]; then pass "F09 E1: alice and bob show the same safety number"
  else fail "F09 E1: the numbers of alice and bob differ or are missing"; fi
  if [ -n "$F09_N_AC" ] && [ "$F09_N_AC" = "$e19_alice_carol" ]; then pass "F09 E1: alice and carol show the same safety number"
  else fail "F09 E1: the numbers of alice and carol differ or are missing"; fi
  if [ -n "$F09_N_AB" ] && [ "$F09_N_AB" != "$F09_N_AC" ]; then pass "F09 E1: the two pairs show different numbers"
  else fail "F09 E1: the numbers of the two pairs are equal or missing"; fi
  if [ -z "$F09_N_AB" ] || [ -z "$F09_N_AC" ]; then return 0; fi

  f09_verify bob verify-bob-alice "$F09_CARD_ALICE" "$F09_N_AB"
  if f09_rc_is 0 && [ "$(f09_account_line "$(f09_stdout verify-bob-alice)" 'contact verified: account')" = "$F09_ACCOUNT_A" ]; then
    pass "F09 E1: bob verified alice with the typed number (stdout is 'contact verified: account <alice>')"
  else fail "F09 E1: bob's verify did not print exactly 'contact verified: account <alice>' (exit $F01_RC, $F01_DIR/verify-bob-alice)"; fi

  f09_message bob alice e1-bob-to-alice
  f09_message alice bob e1-alice-to-bob
  f09_message carol alice e1-carol-to-alice
  f09_message alice carol e1-alice-to-carol
}

# f09_case_e2: a wrong number records nothing and shows no number; an account
# that shares alice's identity key but not her PQ key is another contact.
f09_case_e2() {
  f09_flip_last_digit "$F09_N_AC" >/dev/null || return 0
  e29_wrong=$(f09_flip_last_digit "$F09_N_AC")
  f09_note_number "$e29_wrong"
  f09_verify carol verify-carol-wrong "$F09_CARD_ALICE" "$e29_wrong"
  f09_check_refused verify-carol-wrong "$F09_WRONG"
  f09_add carol add-carol-alice-again "$F09_CARD_ALICE"
  f09_check_added add-carol-alice-again unverified

  f09_tool tool-share-classical "$F09_SEED_ALICE" "$F09_PW_ALICE" share-classical \
    --node "$F09_ADDR2" --list-from "$F01_ADDR" --card-out "$F09_CARD_B"
  if f09_rc_is 0 && F09_ACCOUNT_B=$(f09_account_line "$(f09_stdout tool-share-classical)" 'published: account') \
    && [ "$F09_ACCOUNT_B" != "$F09_ACCOUNT_A" ]; then
    pass "F09 E2: node2 took the records of account B (alice's identity key, another PQ key), another account than alice's"
  else fail "F09 E2: the tool did not publish account B on node2 (exit $F01_RC, $F01_DIR/tool-share-classical)"; return 0; fi

  f09_add bob add-bob-b "$F09_CARD_B"
  f09_check_added add-bob-b unverified; F09_N_NEW=$F09_NUM
  if [ -n "$F09_N_NEW" ] && [ "$F09_N_NEW" != "$F09_N_AB" ]; then pass "F09 E2: account B shows another number than alice's (the number covers the PQ key)"
  else fail "F09 E2: account B shows alice's number or none"; fi
  f09_verify bob verify-bob-b "$F09_CARD_B" "$F09_N_AB"
  f09_check_refused verify-bob-b "$F09_WRONG"
  f09_add bob add-bob-alice-again "$F09_CARD_ALICE"
  f09_check_added add-bob-alice-again verified
  if [ "$F09_NUM" = "$F09_N_AB" ]; then pass "F09 E2: alice stays verified for bob with her own number"
  else fail "F09 E2: bob's number of alice changed"; fi

  f09_msg; e29_first=$F09_MSG
  f09_send alice e2-first-send "$F09_CARD_BOB" "$e29_first"
  if f09_rc_is 0; then pass "F09 E2: alice sent bob a message"; else fail "F09 E2: alice's send failed ($F01_DIR/e2-first-send/stderr)"; return 0; fi
  f09_receive bob e2-first-recv "$F09_CARD_B" "$e29_first"
  f09_check_refused e2-first-recv "$F09_MISMATCH"
  f09_message alice bob e2-second
}

# f09_case_e3: a real node refuses the conflict document; what a hostile node
# serves marks alice changed for bob (verified) and carol (unverified).
f09_case_e3() {
  f09_tool tool-conflict-node1 "$F09_SEED_ALICE" "$F09_PW_ALICE" publish-conflict --node "$F01_ADDR"
  if f09_rc_is 0 && f09_same_text "$(f09_stdout tool-conflict-node1)" "refused: invalid"; then pass "F09 E3: node1, which holds alice's document, refuses the conflict document as invalid"
  else fail "F09 E3: node1 did not refuse the conflict document (exit $F01_RC, $F01_DIR/tool-conflict-node1)"; fi
  f09_tool tool-conflict-node2 "$F09_SEED_ALICE" "$F09_PW_ALICE" publish-conflict --node "$F09_ADDR2" --expect-absent
  if f09_rc_is 0 && f09_same_text "$(f09_stdout tool-conflict-node2)" "refused: invalid
absent: the node holds no document of the account"; then pass "F09 E3: node2, which never saw alice, refuses it too and holds no document of her"
  else fail "F09 E3: node2 did not refuse the conflict document or holds a document (exit $F01_RC, $F01_DIR/tool-conflict-node2)"; fi
  f09_message bob alice e3-before-mark
  if [ "$(f09_count_in "$F01_DIR/e3-before-mark-send/stderr" 'warning:')" -eq 0 ]; then pass "F09 E3: with nothing marked, bob's send carries no warning"
  else fail "F09 E3: a send before any mark warned ($F01_DIR/e3-before-mark-send/stderr)"; fi

  for e39_who in bob carol; do
    f09_tool "tool-serve-$e39_who" "$F09_SEED_ALICE" "$(f09_password "$e39_who")" serve-conflict --node "$F01_ADDR" --profile "/profile/$e39_who.db"
    if f09_rc_is 0 && f09_same_text "$(f09_stdout "tool-serve-$e39_who")" "marked: account $F09_ACCOUNT_A changed"; then
      pass "F09 E3: what a hostile node serves was refused by the contact rules of $e39_who, which marked alice changed"
    else fail "F09 E3: the contact rules of $e39_who did not mark alice changed (exit $F01_RC, $F01_DIR/tool-serve-$e39_who)"; fi
  done

  f09_add bob add-bob-alice-changed "$F09_CARD_ALICE"
  f09_check_added add-bob-alice-changed 'verified, identity changed'
  if [ "$F09_NUM" = "$F09_N_AB" ]; then pass "F09 E3: bob's number of alice is unchanged and still verified (the pin did not move)"
  else fail "F09 E3: bob's number of alice changed"; fi
  f09_add carol add-carol-alice-changed "$F09_CARD_ALICE"
  f09_check_added add-carol-alice-changed 'unverified, identity changed'
  if [ "$F09_NUM" = "$F09_N_AC" ]; then pass "F09 E3: carol's number of alice is unchanged"
  else fail "F09 E3: carol's number of alice changed"; fi

  f09_msg
  f09_send bob e3-bob-blocked "$F09_CARD_ALICE" "$F09_MSG"
  if f09_rc_is 1 && f09_stderr_has e3-bob-blocked "$F09_BLOCKED" \
    && [ "$(f09_count_in "$F01_DIR/e3-bob-blocked/stderr" 'warning:')" -eq 0 ]; then
    pass "F09 E3: bob's send to the verified, changed alice is blocked, with no warning line"
  else fail "F09 E3: bob's send was not blocked as expected (exit $F01_RC, $F01_DIR/e3-bob-blocked)"; fi
  f09_cli alice cli e3-alice-quiet "" "" receive --card-out "$F09_CARD_ALICE" --timeout-secs 10
  if [ "$F01_RC" -ne 0 ] && f09_silent_stdout e3-alice-quiet; then pass "F09 E3: alice received nothing from the blocked send"
  else fail "F09 E3: alice received something, or the wait did not end empty (exit $F01_RC, $F01_DIR/e3-alice-quiet)"; fi
  f09_verify bob verify-bob-changed "$F09_CARD_ALICE" "$F09_N_AB"
  f09_check_refused verify-bob-changed "$F09_REFUSE_VERIFY"

  f09_message carol alice e3-carol-warned
  if [ "$(f09_count_in "$F01_DIR/e3-carol-warned-send/stderr" "$F09_WARNING")" -eq 1 ] \
    && f09_silent_stdout e3-carol-warned-send; then
    pass "F09 E3: carol's send to the changed, unverified alice goes through with the warning once on standard error"
  else fail "F09 E3: carol's send did not carry the warning exactly once on standard error only ($F01_DIR/e3-carol-warned-send)"; fi
}

# f09_case_e4: bob reconfirms; the block lifts.
f09_case_e4() {
  f09_reconfirm bob reconfirm-bob "$F09_CARD_ALICE" "$F09_N_AB"
  if f09_rc_is 0 && f09_same_text "$(f09_stdout reconfirm-bob)" "contact reconfirmed: account $F09_ACCOUNT_A
$F09_NOTE"; then pass "F09 E4: bob reconfirmed alice (stdout is the reconfirmed line and the note)"
  else fail "F09 E4: bob's reconfirm did not print the reconfirmed line and the note (exit $F01_RC, $F01_DIR/reconfirm-bob)"; fi
  f09_add bob add-bob-alice-reconfirmed "$F09_CARD_ALICE"
  f09_check_added add-bob-alice-reconfirmed verified
  if [ "$F09_NUM" = "$F09_N_AB" ]; then pass "F09 E4: alice is verified again for bob with the same number"
  else fail "F09 E4: bob's number of alice changed"; fi
  f09_message bob alice e4-after-reconfirm
  f09_reconfirm bob reconfirm-bob-again "$F09_CARD_ALICE" "$F09_N_AB"
  f09_check_refused reconfirm-bob-again "$F09_NOT_MARKED"
}
