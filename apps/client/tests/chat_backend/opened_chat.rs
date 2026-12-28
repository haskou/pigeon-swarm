// SPDX-License-Identifier: AGPL-3.0-only
//! What the real library says of the contact of a chat that is opened, with no
//! page of the contact list read for it.

use std::time::Duration;

use pigeon_client::backend::Backends;
use pigeon_client::port::chat::{
    AccountKey, AddedBy, ChatContact, ContactFacts, HasWritten, TalkPort as _,
};

use super::node_process::NodeProcess;
use super::sends;
use super::support::{add_by_card, block_on, card_of, opened, wait_for_message};

/// What the newest page of the chat with `with` says of the contact.
fn contact_of_the_chat(backends: &Backends, with: AccountKey) -> Option<ChatContact> {
    match block_on(backends.chat.page(with, None)) {
        Ok(slice) => slice.contact,
        Err(fault) => panic!("the chat was not read: {fault:?}"),
    }
}

/// A contact added by card that `has_written`.
fn by_card(has_written: HasWritten) -> ChatContact {
    ChatContact::Held(ContactFacts {
        added_by: AddedBy::Card,
        has_written,
    })
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn an_opened_chat_knows_how_its_contact_was_added_and_whether_it_has_written() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (_dir_a, ada, _) = opened(&address, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&address, "Bruno Diaz");
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;
    let ada_key = add_by_card(&bruno, &card_of(&ada)).contact.account;

    // An own message is none of the contact.
    sends(&ada, bruno_key, "hello");
    let silent = by_card(HasWritten::NoneStored);
    assert_eq!(contact_of_the_chat(&ada, bruno_key), Some(silent));

    wait_for_message(&bruno, ada_key, Duration::from_secs(90));
    let heard = by_card(HasWritten::Yes);
    assert_eq!(contact_of_the_chat(&bruno, ada_key), Some(heard));
}
