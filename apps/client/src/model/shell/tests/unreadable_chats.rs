// SPDX-License-Identifier: AGPL-3.0-only
//! The count of the chats this device cannot read, from the pages to the column.

use super::conversation::listed;
use super::{moved, port, user};
use crate::model::shell::{PortAnswer, Shell, ShellEffect, ShellEvent, UserEvent};
use crate::port::chat::{ChatEvent, ChatPage, ContactsCursor, Direction, ListFault};
use crate::port::doubles::chat::{chat_row, contact, key};

/// A page with the chat of `byte` and `unreadable` chats that cannot be read.
fn page(byte: u8, unreadable: usize, more: Option<u64>) -> ChatPage {
    let row = chat_row(contact(byte, "x"), Direction::Received, "hi", 1_000);
    ChatPage {
        rows: vec![row],
        unreadable,
        more: more.map(ContactsCursor::new),
        ..ChatPage::default()
    }
}

/// Reads the chats of `shell` again, which gives `answer`.
fn read(shell: &mut Shell, answer: Result<ChatPage, ListFault>) {
    let received = ChatEvent::Received { from: key(1) };
    let effect = moved(shell, ShellEvent::Runtime(received));
    assert!(
        matches!(effect, ShellEffect::LoadChats { .. }),
        "{effect:?}"
    );
    moved(shell, port(PortAnswer::ChatsLoaded(answer)));
}

/// The count of the column.
fn count(shell: &Shell) -> usize {
    shell.column().unreadable_chats
}

#[test]
fn a_read_from_the_first_page_replaces_the_count_and_a_fault_keeps_it() {
    let mut shell = listed();
    read(&mut shell, Ok(page(1, 2, None)));
    assert_eq!(count(&shell), 2);
    read(&mut shell, Err(ListFault::Store));
    assert_eq!(count(&shell), 2);
    read(&mut shell, Ok(page(1, 1, None)));
    assert_eq!(count(&shell), 1);
}

#[test]
fn a_later_page_adds_its_chats_to_the_count() {
    let mut shell = listed();
    read(&mut shell, Ok(page(1, 2, Some(7))));
    let more = user(UserEvent::MoreContactsPressed);
    assert_eq!(
        moved(&mut shell, more),
        ShellEffect::LoadMoreChats(ContactsCursor::new(7))
    );
    assert_eq!(count(&shell), 2);
    let answer = PortAnswer::MoreChatsLoaded(Ok(page(2, 3, None)));
    moved(&mut shell, port(answer));
    assert_eq!(count(&shell), 5);
}

#[test]
fn a_whole_list_with_no_row_is_read_whole_again() {
    let mut shell = listed();
    let none = ChatPage {
        unreadable: 2,
        ..ChatPage::default()
    };
    read(&mut shell, Ok(none));
    let received = ChatEvent::Received { from: key(1) };
    assert_eq!(
        moved(&mut shell, ShellEvent::Runtime(received)),
        ShellEffect::LoadChats { keep: usize::MAX }
    );
}
