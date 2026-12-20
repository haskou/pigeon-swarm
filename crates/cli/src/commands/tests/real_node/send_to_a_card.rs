// SPDX-License-Identifier: AGPL-3.0-only
//! `send` through the CLI against real `pigeon-node`s: a message to a published
//! contact card is delivered and the command ends `Ok`. Two real accounts on two nodes, real
//! sessions and prekeys; the recipient has published its identity and nothing
//! else, so the message goes through its intro queue.

use pigeon_sdk::{ContactCard, DeviceAccount, RegistrationId};

use super::*;
use crate::{
    args::{NetworkIdBytes, SendArgs},
    input::read_input,
};

/// The card of the account `account` made, naming its node.
pub(super) fn card_of(account: &OneDevice) -> ContactCard {
    let account_id =
        DeviceAccount::from_seed_bytes(account.seed.as_bytes(), RegistrationId::generate())
            .unwrap()
            .account_id()
            .unwrap();
    ContactCard::new(&account_id, std::slice::from_ref(&account.address)).unwrap()
}

#[test]
fn a_send_to_a_published_contact_card_delivers_and_ends_ok() {
    let sender = account_with_one_device();
    let recipient = account_with_one_device();
    let folder = tempfile::tempdir().unwrap();
    let card_file = folder.path().join("recipient.card");
    pigeon_test_support::files::write(&card_file, card_of(&recipient).encode()).unwrap();
    let sending = SendArgs {
        third_party: pigeon_sdk::node_address::ThirdPartyAddresses::PublicOnly,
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
    let profile = crate::notice_support::reopen(&sender.first_profile, PASSWORD.as_bytes());

    let outcome = block_on(send_typing_every_started_node(&sending, &input, profile));

    assert!(outcome.is_ok(), "{outcome:?}");
}
