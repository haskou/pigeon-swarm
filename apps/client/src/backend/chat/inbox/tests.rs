// SPDX-License-Identifier: AGPL-3.0-only
//! The event a message of the inbox gives.

use super::message_event;
use crate::port::chat::{AccountKey, ChatEvent, MessageText};

fn key(byte: u8) -> AccountKey {
    AccountKey::new([byte; 32])
}

#[test]
fn a_message_of_an_own_device_gives_no_event() {
    // The library names the own account as the sender of a message of a linked device, never
    // stores it and reports no history error for it: it is no contact, and it holds no unsaved
    // text for a conversation. Nothing else is shown whichever way `saved` reads.
    let own = Some(key(9));
    assert_eq!(message_event(own, key(9), true, b"hi"), None);
    assert_eq!(message_event(own, key(9), false, b"hi"), None);
}

#[test]
fn a_saved_message_of_a_contact_is_announced_by_its_sender() {
    assert_eq!(
        message_event(Some(key(9)), key(1), true, b"hi"),
        Some(ChatEvent::Received { from: key(1) })
    );
}

#[test]
fn a_message_that_could_not_be_saved_carries_its_text() {
    assert_eq!(
        message_event(Some(key(9)), key(1), false, b"hi"),
        Some(ChatEvent::ReceivedNotSaved {
            from: key(1),
            text: MessageText::new("hi".to_owned()),
        })
    );
    assert_eq!(message_event(Some(key(9)), key(1), false, &[0xff]), None);
}

#[test]
fn with_no_account_open_a_sender_is_a_contact() {
    assert_eq!(
        message_event(None, key(1), true, b"hi"),
        Some(ChatEvent::Received { from: key(1) })
    );
}
