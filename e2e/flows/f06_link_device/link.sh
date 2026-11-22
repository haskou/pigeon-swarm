# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flows F06 and F07, CLI step (PS-1329): the linking of a second device, driven
# through the two real commands in two CLI containers, and what the two devices
# show once linked. Functions only, sourced by `cli.sh` after `flow.sh`, whose
# variables and runners they use.

# What the last successful link left: the device id and fingerprint of the new
# device and the device list version the existing device printed.
F06_NEW_ID=""
F06_NEW_FINGERPRINT=""
F06_LIST_VERSION=""

# f06_cancel_new <label>: Ctrl-C to the new device that waits for an account that
# never comes. Pass: exit 1, the code is withdrawn and nothing was received, it
# never showed an account number and it left no profile file.
f06_cancel_new() {
  cn6_new="$F01_DIR/$1-new"
  f06_interrupt "$F06_CLI2"
  f06_finish new "$1-new" "$F06_CLI2"
  f06_check "$1: Ctrl-C ends the new device with exit 1 (exit $F01_RC)" test "$F01_RC" -eq 1
  f06_check "$1: the new device says it withdrew its code and received nothing" f06_has "$cn6_new/stderr" 'cancelled: nothing was received'
  f06_check "$1: the new device never received an account" f06_lacks "$cn6_new/stderr" 'An existing device sent its account to this device.'
  if f06_collect "$F06_NEW_VOLUME" "$F01_DIR/disk-new-after-$1"; then
    f06_check "$1: the new device left no profile file" test -z "$(find "$F01_DIR/disk-new-after-$1" -type f)"
  else fail "$F06_FLOW: $1: cannot collect the volume of the new device"; fi
}

# f06_sent_nothing <label> <existing device run directory>: the existing device
# did not send the account and asked for no account number.
f06_sent_nothing() {
  f06_check "$1: approve-link did not send the account" f06_lacks "$2/stderr" 'Account sent to the new device.'
  f06_check "$1: approve-link asked no account number" f06_lacks "$2/stderr" 'Type yes if they are the same:'
}

# f06_link <label> <wrong-password|refused|success>: one linking, the new device
# (`link-device`, file descriptor 4, volume of the new device) and the existing
# device (`approve-link`, file descriptor 3), the script typing each answer only
# after it compared the two screens. The first two modes end at the check code or
# at the gate and then cancel the new device with Ctrl-C; `success` goes on to the
# account number and ends both with exit 0. Sets F06_NEW_ID, F06_NEW_FINGERPRINT
# and F06_LIST_VERSION on success; leaves the runs `<label>-new` and `<label>-old`
# under $F01_DIR. Returns 1 when the linking could not be driven or, in `success`,
# did not end with both result lines.
f06_link() {
  lk6_label=$1; lk6_mode=$2
  lk6_new="$F01_DIR/$lk6_label-new"
  lk6_old="$F01_DIR/$lk6_label-old"
  # The new device: its password is the first line, then it shows its code.
  f06_launch new "$lk6_label-new" "$F06_CLI2" "$F06_NEW_VOLUME" \
    link-device --profile /profile/phone.db --node "$F01_ADDR"
  f06_say_new "$F06_PW_B"
  if ! f06_wait_text "$F06_CLI2" "$lk6_new/stderr" 'Waiting for the existing device' 120; then
    fail "$F06_FLOW: $lk6_label: link-device showed no code ($lk6_new/stderr)"
    f06_finish new "$lk6_label-new" "$F06_CLI2"
    return 1
  fi
  if ! lk6_code=$(f06_code_of "$lk6_new/stdout") || ! lk6_new_check=$(f06_labelled "$lk6_new/stderr" 'Check code'); then
    fail "$F06_FLOW: $lk6_label: the new device showed no single code and check code ($lk6_new)"
    f06_interrupt "$F06_CLI2"
    f06_finish new "$lk6_label-new" "$F06_CLI2"
    return 1
  fi
  F06_CODES="$F06_CODES$lk6_code
"
  # The existing device: the password of the profile, then the code. The code is
  # on standard input only.
  f06_launch old "$lk6_label-old" "$F01_CLI" "$F01_PROFILE_VOLUME" \
    approve-link --profile /profile/account.db --node "$F01_ADDR" --network "$F01_SERVED_HEX"
  f06_say_old "$F06_PW_A"
  f06_say_old "$lk6_code"
  if ! f06_wait_text "$F01_CLI" "$lk6_old/stderr" 'Type yes if the new device shows the same check code:' 180; then
    fail "$F06_FLOW: $lk6_label: approve-link asked no check code question ($lk6_old/stderr)"
    f06_finish old "$lk6_label-old" "$F01_CLI"
    f06_cancel_new "$lk6_label"
    return 1
  fi
  lk6_old_check=$(f06_labelled "$lk6_old/stderr" 'Check code') || lk6_old_check=""
  if [ -z "$lk6_old_check" ] || [ "$lk6_old_check" != "$lk6_new_check" ]; then
    fail "$F06_FLOW: $lk6_label: the check codes differ or one is missing (new '$lk6_new_check', existing '$lk6_old_check')"
    f06_say_old no
    f06_finish old "$lk6_label-old" "$F01_CLI"
    f06_cancel_new "$lk6_label"
    return 1
  fi
  pass "$F06_FLOW: $lk6_label: the check code is the same on both devices"
  case "$lk6_mode" in
    refused)
      # The question is refused: nothing else is typed, so no password is read.
      f06_say_old no
      f06_finish old "$lk6_label-old" "$F01_CLI"
      f06_check "$lk6_label: a refused check code ends approve-link with exit 1 (exit $F01_RC)" test "$F01_RC" -eq 1
      f06_check "$lk6_label: approve-link says nothing was sent" f06_has "$lk6_old/stderr" 'not sent: the check code was not confirmed; nothing was sent'
      f06_sent_nothing "$lk6_label" "$lk6_old"
      # The gate would read the next line of standard input (here the end of it) and
      # fail with one of these two lines.
      f06_check "$lk6_label: approve-link read no gate password (not wrong)" f06_lacks "$lk6_old/stderr" 'the password is wrong'
      f06_check "$lk6_label: approve-link read no gate password (none missing)" f06_lacks "$lk6_old/stderr" 'no password was read'
      f06_cancel_new "$lk6_label"
      ;;
    wrong-password)
      f06_say_old yes
      f06_say_old "$F06_PW_W"
      f06_finish old "$lk6_label-old" "$F01_CLI"
      f06_check "$lk6_label: a wrong gate password ends approve-link with exit 1 (exit $F01_RC)" test "$F01_RC" -eq 1
      f06_check "$lk6_label: approve-link says the password is wrong and nothing was sent" f06_has "$lk6_old/stderr" 'the password is wrong; nothing was sent'
      f06_sent_nothing "$lk6_label" "$lk6_old"
      f06_cancel_new "$lk6_label"
      ;;
    success) f06_link_through "$lk6_label" "$lk6_new" "$lk6_old" ;;
    *) die "$F06_FLOW: '$lk6_mode' is not a linking mode" ;;
  esac
}

# f06_link_through <label> <new run dir> <existing run dir>: the rest of a
# successful linking: the gate, the account number on both screens, `yes` on both
# once they are equal, the end of both, and what each prints.
f06_link_through() {
  lt6_label=$1; lt6_new=$2; lt6_old=$3
  f06_say_old yes
  f06_say_old "$F06_PW_A"
  if ! f06_wait_text "$F06_CLI2" "$lt6_new/stderr" 'Type yes if they are the same:' 180 \
    || ! f06_wait_text "$F01_CLI" "$lt6_old/stderr" 'Type yes if they are the same:' 180; then
    fail "$F06_FLOW: $lt6_label: a device asked no account number question ($lt6_new/stderr, $lt6_old/stderr)"
    f06_finish old "$lt6_label-old" "$F01_CLI"
    f06_cancel_new "$lt6_label"
    return 1
  fi
  lt6_new_number=$(f06_labelled "$lt6_new/stderr" 'Account number') || lt6_new_number=""
  lt6_old_number=$(f06_labelled "$lt6_old/stderr" 'Account number') || lt6_old_number=""
  lt6_check=$(f06_labelled "$lt6_new/stderr" 'Check code') || lt6_check=""
  if [ -n "$lt6_new_number" ] && [ "$lt6_new_number" = "$lt6_old_number" ]; then
    pass "$F06_FLOW: $lt6_label: the account number is the same on both devices"
    f06_say_new yes
    f06_say_old yes
  else
    fail "$F06_FLOW: $lt6_label: the account numbers differ or one is missing (new '$lt6_new_number', existing '$lt6_old_number')"
    f06_say_new no
    f06_say_old no
  fi
  f06_check "$lt6_label: the account number is not the check code" test "$lt6_new_number" != "$lt6_check"
  f06_finish old "$lt6_label-old" "$F01_CLI"
  lt6_old_rc=$F01_RC
  f06_finish new "$lt6_label-new" "$F06_CLI2"
  lt6_new_rc=$F01_RC
  f06_check "$lt6_label: approve-link exited 0 (exit $lt6_old_rc)" test "$lt6_old_rc" -eq 0
  f06_check "$lt6_label: link-device exited 0 (exit $lt6_new_rc)" test "$lt6_new_rc" -eq 0
  # The texts the wrong-password and refused runs must NOT show (f06_cancel_new,
  # f06_sent_nothing), present here: a rewording of them cannot leave those checks green.
  f06_check "$lt6_label: approve-link says the account was sent" f06_has "$lt6_old/stderr" 'Account sent to the new device.'
  f06_check "$lt6_label: link-device says it received the account" f06_has "$lt6_new/stderr" 'An existing device sent its account to this device.'
  f06_linked_lines "$lt6_label" "$lt6_new" "$lt6_old"
}

# f06_linked_lines <label> <new run dir> <existing run dir>: the result lines of
# the two devices name the same device and the same fingerprint. Sets
# F06_NEW_ID, F06_NEW_FINGERPRINT and F06_LIST_VERSION. Returns 1 when a line is
# missing.
f06_linked_lines() {
  ll6_label=$1; ll6_new=$2; ll6_old=$3
  ll6_old_line=$(grep -E -x 'device [0-9]+ linked: fingerprint [0-9A-Za-z]{4}(-[0-9A-Za-z]{4}){3}, device list version [0-9]+' "$ll6_old/stdout") || ll6_old_line=""
  ll6_new_line=$(grep -E -x 'linked: this device is device [0-9]+ of the account, fingerprint [0-9A-Za-z]{4}(-[0-9A-Za-z]{4}){3}' "$ll6_new/stdout") || ll6_new_line=""
  if [ -z "$ll6_old_line" ] || [ -z "$ll6_new_line" ]; then
    fail "$F06_FLOW: $ll6_label: a device printed no result line (existing '$ll6_old_line', new '$ll6_new_line')"
    return 1
  fi
  F06_NEW_ID=$(printf '%s\n' "$ll6_old_line" | awk '{ print $2 }')
  F06_NEW_FINGERPRINT=$(printf '%s\n' "$ll6_old_line" | awk '{ sub(/,$/, "", $5); print $5 }')
  F06_LIST_VERSION=$(printf '%s\n' "$ll6_old_line" | awk '{ print $NF }')
  ll6_new_id=$(printf '%s\n' "$ll6_new_line" | awk '{ print $6 }')
  ll6_new_fingerprint=$(printf '%s\n' "$ll6_new_line" | awk '{ print $NF }')
  f06_check "$ll6_label: both devices name device $F06_NEW_ID" test "$ll6_new_id" = "$F06_NEW_ID"
  f06_check "$ll6_label: both devices print the same fingerprint" test "$ll6_new_fingerprint" = "$F06_NEW_FINGERPRINT"
  f06_check "$ll6_label: the new device is device 2 and the list is at version 2" test "$F06_NEW_ID.$F06_LIST_VERSION" = 2.2
}

# f06_check_devices <run> <profile volume> <profile file> <password> <own id>:
# `devices` of one device lists two active devices, marks only the own row, shows
# the fingerprint both linking commands printed on the row of the new device and
# raises no own-device notice (a device raises none for a change it made itself,
# and the new device none for its own listing).
f06_check_devices() {
  cd6_run=$1; cd6_own=$5
  f06_cli "$cd6_run" "$2" "$4" devices --profile "/profile/$3"
  cd6_out="$F01_DIR/$cd6_run/stdout"
  f06_check "$cd6_run: devices exited 0 (exit $F01_RC)" test "$F01_RC" -eq 0
  f06_check "$cd6_run: devices lists two active devices" test "$(f06_active_rows "$cd6_out")" -eq 2
  f06_check "$cd6_run: devices marks the row of device $cd6_own as this device" f06_row_marked "$cd6_out" "$cd6_own"
  f06_check "$cd6_run: devices marks only one row" test "$(grep -c -F '(this device)' "$cd6_out")" -eq 1
  f06_check "$cd6_run: the row of device $F06_NEW_ID shows the fingerprint the linking printed" test "$(f06_row_fingerprint "$cd6_out" "$F06_NEW_ID")" = "$F06_NEW_FINGERPRINT"
  f06_check "$cd6_run: devices raised no own-device notice" f06_lacks "$F01_DIR/$cd6_run/stderr" 'own-device notice'
}

# f06_check_unlock <name> <password> <expect: ok|refused>: `unlock` of the profile
# of the new device with that password: it opens with its own password, and a
# password that is not its own is refused.
f06_check_unlock() {
  cu6_run=$1; cu6_expect=$3
  f06_cli "$cu6_run" "$F06_NEW_VOLUME" "$2" unlock --profile /profile/phone.db
  case "$cu6_expect" in
    ok)
      f06_check "$cu6_run: the profile of the new device opens with its password" test "$F01_RC" -eq 0
      f06_check "$cu6_run: unlock says the key is protected by the password alone" f06_has "$F01_DIR/$cu6_run/stdout" 'profile unlocked: key protection password-only'
      ;;
    refused)
      f06_check "$cu6_run: a password that is not its own is refused (exit $F01_RC)" test "$F01_RC" -eq 1
      f06_check "$cu6_run: the refusal says the password or the device key is wrong" f06_has "$F01_DIR/$cu6_run/stderr" 'the password or the device key is wrong'
      ;;
    *) die "$F06_FLOW: '$cu6_expect' is neither ok nor refused" ;;
  esac
}

# f06_after_link: what the two devices show once they are linked.
f06_after_link() {
  f06_check_devices run-devices-existing "$F01_PROFILE_VOLUME" account.db "$F06_PW_A" 1
  f06_check_devices run-devices-new "$F06_NEW_VOLUME" phone.db "$F06_PW_B" "$F06_NEW_ID"
  f06_check_unlock run-unlock-new "$F06_PW_B" ok
  f06_check_unlock run-unlock-new-wrong "$F06_PW_W" refused
  f06_check_unlock run-unlock-new-other "$F06_PW_A" refused
}
