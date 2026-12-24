// SPDX-License-Identifier: AGPL-3.0-only
//! The event a message of the inbox gives.

use super::message_event;
use crate::port::chat::{AccountKey, ChatEvent, MessageText, NotSavedWhy};

fn key(byte: u8) -> AccountKey {
    AccountKey::new([byte; 32])
}

#[test]
fn a_message_of_an_own_device_gives_no_event() {
    // The library names the own account as the sender of a message of a linked device, never
    // stores it and reports no history error for it: it is no contact, and it holds no unsaved
    // text for a conversation. Nothing is shown whatever is said of its storing.
    let own = Some(key(9));
    assert_eq!(message_event(own, key(9), None, b"hi"), None);
    let unsaved = Some(NotSavedWhy::Other);
    assert_eq!(message_event(own, key(9), unsaved, b"hi"), None);
}

#[test]
fn a_saved_message_of_a_contact_is_announced_by_its_sender() {
    assert_eq!(
        message_event(Some(key(9)), key(1), None, b"hi"),
        Some(ChatEvent::Received { from: key(1) })
    );
}

#[test]
fn a_message_that_could_not_be_saved_carries_its_text_and_why() {
    for why in [
        NotSavedWhy::ChatFull,
        NotSavedWhy::HistoryFull,
        NotSavedWhy::Other,
    ] {
        assert_eq!(
            message_event(Some(key(9)), key(1), Some(why), b"hi"),
            Some(ChatEvent::ReceivedNotSaved {
                from: key(1),
                why,
                text: MessageText::new("hi".to_owned()),
            })
        );
        assert_eq!(
            message_event(Some(key(9)), key(1), Some(why), &[0xff]),
            None
        );
    }
}

#[test]
fn with_no_account_open_a_sender_is_a_contact() {
    assert_eq!(
        message_event(None, key(1), None, b"hi"),
        Some(ChatEvent::Received { from: key(1) })
    );
}
