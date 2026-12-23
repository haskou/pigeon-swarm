// SPDX-License-Identifier: AGPL-3.0-only
//! What `send` says when the recipient has no active device, against a real `pigeon-node`: the
//! command fails and says why, nothing is written and the account does not become a
//! correspondent. The recipient revokes its only device with `revoke-device`, so the node serves a
//! list with no active device; the sender's profile, the node and the commands are real.

use pigeon_sdk::{DeviceId, error::SdkError};

use super::{
    super::{CommandError, revoke_device, send},
    resend_queued::{NETWORK, card_file, profile_args, resend_to, send_message},
    send_to_a_card::card_of,
    *,
};
use crate::{
    args::{DialArgs, NetworkIdBytes, RevokeDeviceArgs, SendArgs},
    input::read_input,
    notice_support::{OneDevice, PASSWORD, account_with_one_device, reopen},
    scripted::Scripted,
};

/// The recipient revokes its only device, which is its own: the node now serves a list of the
/// account with no active device.
fn recipient_revokes_its_only_device(recipient: &OneDevice) {
    let args = RevokeDeviceArgs {
        dial: DialArgs::default(),
        profile: profile_args(recipient),
        node: recipient.address.clone(),
        device: DeviceId::new(1).unwrap(),
    };
    let profile = reopen(&recipient.first_profile, PASSWORD.as_bytes());
    let mut stdin = Scripted::piped(format!("yes\n{PASSWORD}\n").as_bytes());
    // Several threads: the connector spawns tasks that a current-thread handle would not drive.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let revoked = revoke_device(&args, &profile, &mut stdin, runtime.handle());

    assert!(revoked.is_ok(), "{revoked:?}");
}

#[test]
fn a_send_to_an_account_with_no_active_device_fails_with_the_reason_and_writes_nothing() {
    let (sender, recipient) = (account_with_one_device(), account_with_one_device());
    recipient_revokes_its_only_device(&recipient);
    let folder = tempfile::tempdir().unwrap();
    let card = card_of(&recipient);
    let path = card_file(folder.path(), "recipient.card", &card);

    let refused = send_message(&sender, &path, b"to nobody");

    let error = refused.unwrap_err();
    assert!(
        matches!(error, CommandError::Sdk(SdkError::NoActiveDevice)),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "the recipient has no active device",
        "the command says why"
    );
    let profile = reopen(&sender.first_profile, PASSWORD.as_bytes());
    let account = profile
        .held_contact_account(&card)
        .unwrap()
        .expect("the list the send fetched was stored as the contact");
    assert!(
        !profile.is_correspondent(&account).unwrap(),
        "the account did not become a correspondent"
    );
    drop(profile);
    assert!(
        resend_to(&sender, &path).is_ok(),
        "nothing was queued or kept for the recipient"
    );
}

#[test]
fn the_process_entry_of_send_fails_for_an_account_with_no_active_device_too() {
    let (sender, recipient) = (account_with_one_device(), account_with_one_device());
    recipient_revokes_its_only_device(&recipient);
    let folder = tempfile::tempdir().unwrap();
    let path = card_file(folder.path(), "recipient.card", &card_of(&recipient));
    let args = SendArgs {
        dial: DialArgs::default(),
        profile: profile_args(&sender),
        // The sender types the node of the recipient, so the command itself may reach it.
        node: vec![sender.address.clone(), recipient.address.clone()],
        network: NetworkIdBytes(NETWORK.to_vec()),
        to: path,
        card_out: None,
    };
    let input = read_input(&b"to nobody"[..], false).unwrap();
    let profile = reopen(&sender.first_profile, PASSWORD.as_bytes());

    let outcome = block_on(Box::pin(send(&args, &input, profile)));

    assert!(
        matches!(outcome, Err(CommandError::Sdk(SdkError::NoActiveDevice))),
        "the entry of the command refuses: {outcome:?}"
    );
}
