#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F07, CLI step (e2e/flows.yaml): an account revokes
# one of its own devices through the real `pigeon-cli revoke-device`, on the
# account F06 links (the same two commands), against a real `pigeon-node`
# container on an internal network, with a contact. `run.sh` of this directory
# runs the SDK test first and then this script; both must pass.
#
#   e2e/flows/f07_revoke_device/cli.sh
#
# The rotation of the mailbox write keys that follows a revocation is NOT proven
# here: its proof is the SDK test crates/libp2p-client/tests/f07_revoke_device/
# rotation.rs (the rotation runs only past the deadline the product drew, 1 h to
# 48 h, so a container run cannot reach it). This
# script shows only what the CLI says about it (`devices` names the network whose
# rotation is not finished).
#
# It reuses the functions of F06 (flow.sh, link.sh and scan.sh of the F06
# directory, sourced as a library: the devices, the linking, the CLI runners, the
# canary scan) and, through them, those of F01. The
# account, its two devices and the volumes are F06's; the contact is a third
# account (`carol.db`) on the volume of the existing device. Public contact cards
# go through the share volume.
#
# What happens:
#   1. The account of F06: device 1 (`account.db`) and device 2 (`phone.db`),
#      linked by `link-device` and `approve-link` (the success path of F06 with all
#      its checks), and a contact `carol` with her own account.
#   2. Device 1 and carol write a card, carol adds the account's card, and both
#      devices add carol's card. Pass (control): two messages of device 2 reach carol
#      and her `receive` accepts each from the account.
#   3. Device 2 sends a third message, then device 1 revokes device 2 with
#      `revoke-device`. A wrong password at the gate signs nothing; the right one
#      prints `device 2 revoked: list version 3`, one above the list the linking
#      made (the node serves it: the command reads it back). `devices` shows
#      device 2 `revoked` and the rotation that the revocation started.
#   4. The contact stops accepting device 2 and goes on accepting device 1: device 1
#      sends her a message after the revocation, and one `receive` of hers, which
#      fetches the account's list, refuses device 2's third message, sent before the
#      revocation and still waiting at the node, and accepts the later one of device 1
#      within 30 s. A `receive` that is slow or cannot reach the node accepts nothing,
#      so it fails the check and does not pass for a refusal.
#   5. The revoked device, which does not know yet, tries `revoke-device` on
#      device 1: the node's list shows it its own revocation, it signs nothing and
#      raises its own-device notice (this device was removed); its `send` is then
#      refused and nothing is sent, and its `devices` lists it `removed`.
#   6. The canary scan of F06 plus the payloads of the five messages and the
#      password of the contact: the seed of each account, the passwords, the keys
#      the seeds derive (e2e/harness/derive_oracle.py) and the payloads are in
#      none of the CLI's output, the saved `docker inspect`, the node's logs and
#      disk, the profiles or the traffic, after a control that finds a planted
#      copy in each place. The mailbox write keys of the account are random,
#      kept sealed in the profile and shown nowhere, so the flow cannot read
#      them; the keys the seed derives are the keys it can read.
#
# Environment: as F06 (e2e/flows.yaml), with its own prefix:
#   E2E_F07_PREFIX=pigeon-f07   name prefix of every container, volume and network
#                               of the run. Use pigeon-<name>-... when you run it by
#                               hand.
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
E2E_F01_PREFIX="${E2E_F07_PREFIX:-pigeon-f07}"
export E2E_F01_PREFIX
F06_FLOW=F07
# shellcheck source=../f06_link_device/flow.sh
. e2e/flows/f06_link_device/flow.sh
# shellcheck source=../f06_link_device/link.sh
. e2e/flows/f06_link_device/link.sh
# shellcheck source=../f06_link_device/scan.sh
. e2e/flows/f06_link_device/scan.sh

# The password of the contact, the payload carol is asked to expect and the two
# cards (on the share volume).
F07_PW_C=""
F07_MESSAGE=""
F07_CARD_ALICE=/share/alice.card
F07_CARD_CAROL=/share/carol.card

# f07_cli <run> <alice1|alice2|carol> <tail> <subcommand> [argument]...: one run of
# the CLI as that device. Standard input is the password of the device, then
# <tail> if it is not empty (a message, the answer and the password again).
# `send` and `receive` get the node and the network; the profile is added after
# the subcommand. Leaves its files in $F01_DIR/<run> and sets F01_RC.
f07_cli() {
  c7_run=$1; c7_who=$2; c7_tail=$3; c7_sub=$4; shift 4
  case "$c7_who" in
    alice1) c7_volume=$F01_PROFILE_VOLUME; c7_file=account.db; c7_pw=$F06_PW_A ;;
    alice2) c7_volume=$F06_NEW_VOLUME; c7_file=phone.db; c7_pw=$F06_PW_B ;;
    carol) c7_volume=$F01_PROFILE_VOLUME; c7_file=carol.db; c7_pw=$F07_PW_C ;;
    *) die "F07: '$c7_who' is not alice1, alice2 or carol" ;;
  esac
  case "$c7_sub" in
    send|receive) set -- --node "$F01_ADDR" --network "$F01_SERVED_HEX" "$@" ;;
    revoke-device) set -- --node "$F01_ADDR" "$@" ;;
    *) ;;
  esac
  if [ -n "$c7_tail" ]; then
    c7_stdin="$c7_pw
$c7_tail"
  else
    c7_stdin=$c7_pw
  fi
  f06_cli "$c7_run" "$c7_volume" "$c7_stdin" "$c7_sub" --profile "/profile/$c7_file" "$@"
}

# f07_message: a new payload, kept as a canary (F06_EXTRA_SECRETS) and set in
# F07_MESSAGE.
f07_message() {
  F07_MESSAGE="REVOKE-MSG-$(f01_random 'A-Za-z0-9' 24)"
  F06_EXTRA_SECRETS="$F06_EXTRA_SECRETS $F07_MESSAGE"
}

# f07_cards: the account's card (written by device 1) and the contact's card, both
# on the share volume, and the contacts: carol adds the account, each device of the
# account adds carol.
f07_cards() {
  f07_cli run-card-alice alice1 "" receive --card-out "$F07_CARD_ALICE" --timeout-secs 3
  f06_check "device 1 wrote the card of the account" f06_has "$F01_DIR/run-card-alice/stderr" 'contact card written'
  f07_cli run-card-carol carol "" receive --card-out "$F07_CARD_CAROL" --timeout-secs 3
  f06_check "carol wrote her card" f06_has "$F01_DIR/run-card-carol/stderr" 'contact card written'
  f07_cli run-add-alice carol "" add-contact --card "$F07_CARD_ALICE"
  f06_check "carol added the account (exit $F01_RC)" test "$F01_RC" -eq 0
  f07_cli run-add-carol alice2 "" add-contact --card "$F07_CARD_CAROL"
  f06_check "device 2 added carol (exit $F01_RC)" test "$F01_RC" -eq 0
  f07_cli run-add-carol-1 alice1 "" add-contact --card "$F07_CARD_CAROL"
  f06_check "device 1 added carol (exit $F01_RC)" test "$F01_RC" -eq 0
}

# f07_receive_from_account <run> <timeout seconds>: carol's `receive`, which must
# take the message in F07_MESSAGE from the account of the card of device 1 (it
# fetches the account's device list first, so a revocation the node serves
# reaches it).
f07_receive_from_account() {
  f07_cli "$1" carol "$F07_MESSAGE" receive --card-out "$F07_CARD_CAROL" --expect-sender "$F07_CARD_ALICE" --expect-stdin --timeout-secs "$2"
}

# f07_baseline: the control. Device 2, still listed, sends carol two messages and
# her `receive` accepts each from the account (the second one goes through the
# session the first opened): without it a refusal after the revocation would
# prove nothing.
f07_baseline() {
  for bl7_run in baseline-first baseline-second; do
    f07_message
    f07_cli "run-send-$bl7_run" alice2 "$F07_MESSAGE" send --to "$F07_CARD_CAROL"
    f06_check "$bl7_run: device 2 sent carol a message before the revocation (exit $F01_RC)" test "$F01_RC" -eq 0
    f06_check "$bl7_run: send says the message was sent" f06_has "$F01_DIR/run-send-$bl7_run/stderr" 'message sent'
    f07_receive_from_account "run-receive-$bl7_run" 30
    f06_check "$bl7_run: carol accepted it from the account (exit $F01_RC)" test "$F01_RC" -eq 0
    f06_check "$bl7_run: carol's receive says the message was decrypted" f06_has "$F01_DIR/run-receive-$bl7_run/stderr" 'message received and decrypted'
    f06_check "$bl7_run: carol's receive says the payload matches" f06_has "$F01_DIR/run-receive-$bl7_run/stdout" 'payload matches'
  done
}

# f07_revoke: device 2 sends a third message, then device 1 revokes device 2: a
# wrong password at the gate signs nothing, the right one revokes and prints the
# next list version.
f07_revoke() {
  f07_message
  f07_cli run-send-before alice2 "$F07_MESSAGE" send --to "$F07_CARD_CAROL"
  f06_check "device 2 sent carol a third message before the revocation (exit $F01_RC)" test "$F01_RC" -eq 0
  f07_cli run-revoke-wrong alice1 "yes
$F06_PW_W" revoke-device --device "$F06_NEW_ID"
  f06_check "a wrong password at the gate ends revoke-device with exit 1 (exit $F01_RC)" test "$F01_RC" -eq 1
  f06_check "revoke-device says the password is wrong and nothing was signed" f06_has "$F01_DIR/run-revoke-wrong/stderr" 'the password is wrong; nothing was signed'
  f06_check "revoke-device printed no revocation" f06_lacks "$F01_DIR/run-revoke-wrong/stdout" 'revoked'
  f07_cli run-revoke alice1 "yes
$F06_PW_A" revoke-device --device "$F06_NEW_ID"
  f06_check "revoke-device exited 0 (exit $F01_RC)" test "$F01_RC" -eq 0
  f06_check "the revoke question named the fingerprint of the linked key" f06_has "$F01_DIR/run-revoke/stderr" "fingerprint $F06_NEW_FINGERPRINT"
  f06_check "revoke-device printed device $F06_NEW_ID revoked at list version $((F06_LIST_VERSION + 1)), one above the link" \
    f06_has "$F01_DIR/run-revoke/stdout" "device $F06_NEW_ID revoked: list version $((F06_LIST_VERSION + 1))"
}

# f07_after_revoke: what each party shows once the node serves the list that
# revokes device 2.
f07_after_revoke() {
  f07_cli run-devices-revoked alice1 "" devices
  f06_check "devices of device 1 exited 0 (exit $F01_RC)" test "$F01_RC" -eq 0
  f06_check "devices shows device $F06_NEW_ID revoked" test "$(f06_row "$F01_DIR/run-devices-revoked/stdout" "$F06_NEW_ID" | awk '{ print $5 }')" = revoked
  f06_check "devices names the network whose mailbox rotation the revocation started" \
    f06_has "$F01_DIR/run-devices-revoked/stdout" "mailbox rotation not finished in network $F01_SERVED_HEX"
  f07_contact_refuses
  f07_revoked_device
}

# f07_contact_refuses: carol no longer accepts device 2 and still accepts device 1.
# Device 1 sends her a message after the revocation. The third message of device 2,
# sent before the revocation, still waits in the same queue of the node and is older,
# so the one `receive` below comes to it first. `receive` ends at the first message it
# opens: if it opened the one of device 2, the payload would not match and the run
# would fail. It must skip that one, the only other message that waits (one log line),
# and accept the one of device 1 from the account in time. The same path took the two
# messages of the control (f07_baseline), so the refusal is the revocation's.
f07_contact_refuses() {
  f07_message
  f07_cli run-send-after alice1 "$F07_MESSAGE" send --to "$F07_CARD_CAROL"
  f06_check "device 1 sent carol a message after the revocation (exit $F01_RC)" test "$F01_RC" -eq 0
  f06_check "send says the message of device 1 was sent" f06_has "$F01_DIR/run-send-after/stderr" 'message sent'
  f07_receive_from_account run-receive-after 30
  f06_check "carol accepted the message of device 1 from the account (exit $F01_RC)" test "$F01_RC" -eq 0
  f06_check "carol's receive says the payload matches the message of device 1" f06_has "$F01_DIR/run-receive-after/stdout" 'payload matches'
  f06_check "carol's receive names device 1 as the sender" grep -q -E '^sender: account [0-9a-f]{64} device 1$' "$F01_DIR/run-receive-after/stderr"
  f06_check "carol's receive refused the kept message of the revoked device" test "$(grep -c -F 'skipped a blob that does not open' "$F01_DIR/run-receive-after/stderr")" -eq 1
}

# f07_revoked_device: device 2 does not know yet that it was revoked. It tries to
# revoke device 1: the node's list shows it its own revocation, it signs nothing
# and raises its own-device notice (the notice is the first thing the next
# commands print too); then its `send` is refused and its `devices` lists it
# `removed`.
f07_revoked_device() {
  f07_cli run-revoke-by-removed alice2 "yes
$F06_PW_B" revoke-device --device 1
  f06_check "the revoked device cannot revoke another device (exit $F01_RC)" test "$F01_RC" -eq 1
  f06_check "the revoked device raises its own-device notice" f06_has "$F01_DIR/run-revoke-by-removed/stderr" 'pigeon-cli: own-device notice'
  f06_check "the notice says this device was removed from the account" f06_has "$F01_DIR/run-revoke-by-removed/stderr" 'this device was removed from the account'
  f06_check "the revoked device published no revocation" f06_has "$F01_DIR/run-revoke-by-removed/stderr" 'the revocation of device 1 was not published and nothing was kept'
  f06_check "the revoked device printed no revocation" test ! -s "$F01_DIR/run-revoke-by-removed/stdout"
  f07_message
  f07_cli run-send-removed alice2 "$F07_MESSAGE" send --to "$F07_CARD_CAROL"
  f06_check "the revoked device sends nothing (exit $F01_RC)" test "$F01_RC" -eq 1
  f06_check "the refusal of send says this device was removed from the account" f06_has "$F01_DIR/run-send-removed/stderr" 'pigeon-cli: this device was removed from the account'
  f06_check "the revoked device did not send the message" f06_lacks "$F01_DIR/run-send-removed/stderr" 'message sent'
  f07_cli run-devices-removed alice2 "" devices
  f06_check "the revoked device lists itself removed" test "$(f06_row "$F01_DIR/run-devices-removed/stdout" "$F06_NEW_ID" | awk '{ print $5 }')" = removed
  f06_check "the removed row is the one marked (this device)" f06_row_marked "$F01_DIR/run-devices-removed/stdout" "$F06_NEW_ID"
}

# f07_flow: the account of F06 with its two devices, the contact, the control, the
# revocation and what follows.
f07_flow() {
  if ! f06_setup; then fail "F07: the account was not made, the flow cannot run"; return 0; fi
  if ! f06_link link success; then fail "F07: the linking did not complete"; return 0; fi
  F07_PW_C=$(f01_random 'A-Za-z0-9' 24)
  F06_EXTRA_SECRETS="$F07_PW_C"
  if ! f06_create_account run-create-carol carol.db "$F07_PW_C"; then fail "F07: the account of the contact was not made"; return 0; fi
  f07_cards
  f07_baseline
  f07_revoke
  f07_after_revoke
}

f06_begin
f07_flow
f06_end
