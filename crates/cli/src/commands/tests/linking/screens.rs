// SPDX-License-Identifier: AGPL-3.0-only
//! The screens of both linking commands (A2, A3, A4, B1, B3, B5, B6, B7), their
//! warnings W1 and W2 and `SENT_NOTE`, byte for byte against the oracle written
//! out here.

use crate::notice_support::sdk_key;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_sdk::{
    DeviceFingerprint, DeviceId, linking::ProvisioningReceipt, profile::GrantsPending,
};

use super::account_number;
use crate::commands::linking::{
    PASTE_WARNING, SEED_WARNING, SENT_NOTE, code_screen, existing_account_number,
    grants_pending_line, linked_line, listed_lines, new_device_account_number, send_question,
    sent_lines,
};

const W1: &str =
    "Never paste a code someone sent you: paste only the code that your own new device shows now.";
const W2: &str = "Linking sends this account's recovery seed to the new device. The seed is the \
                  whole account: never give it to anyone, and only a new account takes it back.";
const SENT: &str = "The recovery seed was already sent to that device and cannot be recalled: \
                    if it is not your device, follow SE-01 (seed exposure: make a new account).";

/// The grant sentence of B5 and A4 for `count` and the device that heals it.
fn grant_line(count: &str, device: &str) -> String {
    format!(
        "{count} write grants did not fit the account transfer and this version does not send \
         them: {device} reaches each of those contacts by a first message, and the contact's \
         answer gives the grant again."
    )
}

fn receipt(grants_pending: usize, correspondents_not_carried: usize) -> ProvisioningReceipt {
    ProvisioningReceipt {
        grants_sent: 2,
        grants_pending,
        grants_total: 2 + u32::try_from(grants_pending).unwrap(),
        correspondents_sent: 1,
        correspondents_not_carried,
    }
}

#[test]
fn the_three_warnings_are_word_for_word_the_holder_texts() {
    assert_eq!(PASTE_WARNING, W1);
    assert_eq!(SEED_WARNING, W2);
    assert_eq!(SENT_NOTE, SENT);
}

#[test]
fn the_new_device_shows_its_check_code_labelled_in_four_groups_then_w2() {
    let check = account_number();
    let groups = check.to_display_text();
    let screen = code_screen(&check);
    assert_eq!(
        screen.before,
        "Linking code (valid for 2 minutes, for one device):"
    );
    assert_eq!(
        screen.after,
        format!(
            "Check code: {groups}\nOn your existing device run pigeon-cli approve-link and paste \
             this code. Send only if the check code it shows is the same in all four groups.\n\
             {W2}\nWaiting for the existing device. Press Ctrl-C to cancel and withdraw the \
             code.\n"
        )
    );
    assert_eq!(groups.split(' ').count(), 4);
}

#[test]
fn both_account_number_questions_are_the_holder_texts() {
    let number = account_number();
    let groups = number.to_display_text();
    assert_eq!(
        new_device_account_number(&number),
        format!(
            "An existing device sent its account to this device.\nAccount number: {groups}\n\
             Compare all four groups with the account number on the existing device.\nType yes \
             if they are the same:\n"
        )
    );
    assert_eq!(
        existing_account_number(&number),
        format!(
            "The new device shows the account number once it has received the account.\n\
             Account number: {groups}\nCompare all four groups with the account number on the \
             new device.\nType yes if they are the same:\n"
        )
    );
}

#[test]
fn the_send_question_shows_the_check_code_and_w2_before_the_yes() {
    let check = account_number();
    assert_eq!(
        send_question(&check),
        format!(
            "Send your account to this device?\nCheck code: {}\nCompare all four groups with \
             the check code on the new device.\n{W2}\nType yes if the new device shows the same \
             check code:\n",
            check.to_display_text()
        )
    );
}

#[test]
fn the_send_says_what_was_not_carried_and_never_that_grants_follow() {
    assert_eq!(
        sent_lines(&receipt(0, 0)),
        "Account sent to the new device.\n"
    );
    assert_eq!(
        sent_lines(&receipt(1, 0)),
        format!(
            "Account sent to the new device.\n{}\n",
            grant_line("1", "the new device")
        )
    );
    assert_eq!(
        sent_lines(&receipt(3, 2)),
        format!(
            "Account sent to the new device.\n2 contacts were not carried: accept each of them \
             again on the new device.\n{}\n",
            grant_line("3", "the new device")
        )
    );
    for pending in [0, 1, 3] {
        let lines = sent_lines(&receipt(pending, 1));
        assert!(
            !lines.contains("follow") && !lines.contains("arrive"),
            "{lines}"
        );
    }
}

#[test]
fn the_new_device_grant_line_follows_the_count_it_keeps() {
    assert_eq!(grants_pending_line(GrantsPending::Complete), None);
    assert_eq!(
        grants_pending_line(GrantsPending::Arriving {
            received: 0,
            expected: 3
        }),
        Some(grant_line("3", "this device"))
    );
    assert_eq!(
        grants_pending_line(GrantsPending::Incomplete),
        Some(grant_line("Some", "this device"))
    );
}

#[test]
fn the_fingerprint_lines_come_after_the_listing_hyphenated() {
    let key = DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let fingerprint = DeviceFingerprint::of(&sdk_key(&key));
    let text = fingerprint.to_string();
    assert_eq!(text.len(), 19);
    let device = DeviceId::new(2).unwrap();
    assert_eq!(
        listed_lines(device, &fingerprint, 7),
        (
            format!("device 2 linked: fingerprint {text}, device list version 7"),
            "The new device shows this fingerprint on its own row of pigeon-cli devices."
        )
    );
    assert_eq!(
        linked_line(device, &text),
        format!("linked: this device is device 2 of the account, fingerprint {text}")
    );
}
