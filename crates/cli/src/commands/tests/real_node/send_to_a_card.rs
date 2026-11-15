// SPDX-License-Identifier: AGPL-3.0-only
//! `send` through the CLI against real `pigeon-node`s (card PS-1245, row 24 of
//! the gate mutant campaign of PS-1159): a message to a published contact card is
//! delivered and the command ends `Ok`. Two real accounts on two nodes, real
//! sessions and prekeys; the recipient has published its identity and nothing
//! else, so the message goes through its intro queue.

use pigeon_sdk::{ContactCard, DeviceAccount, RegistrationId};

use super::super::send;
use super::*;
use crate::{
    args::{NetworkIdBytes, SendArgs},
    input::read_input,
};

/// The card of the account `account` made, naming its node.
fn card_of(account: &OneDevice) -> ContactCard {
    let account_id =
        DeviceAccount::from_seed_bytes(account.seed.as_bytes(), RegistrationId::generate())
            .unwrap()
            .account_id()
            .unwrap();
    ContactCard::new(&account_id, std::slice::from_ref(&account.address)).unwrap()
}

#[test]
fn a_send_to_a_published_contact_card_delivers_and_ends_ok() {
    let _lock = crate::profile::kdf_slots::exclusive_memory_lock();
    let sender = account_with_one_device();
    let recipient = account_with_one_device();
    let folder = tempfile::tempdir().unwrap();
    let card_file = folder.path().join("recipient.card");
    crate::test_files::write(&card_file, card_of(&recipient).encode()).unwrap();
    let sending = SendArgs {
        profile: ProfileArgs {
            profile: sender.first_profile.clone(),
            password_file: None,
        },
        node: vec![sender.address.clone()],
        network: NetworkIdBytes(b"public".to_vec()),
        to: card_file,
        card_out: None,
    };
    let input = read_input(&b"a message for the recipient"[..], false).unwrap();
    let profile = Profile::open(&sender.first_profile, PASSWORD.as_bytes()).unwrap();

    let outcome = run(send(&sending, &input, profile));

    assert!(outcome.is_ok(), "{outcome:?}");
}
