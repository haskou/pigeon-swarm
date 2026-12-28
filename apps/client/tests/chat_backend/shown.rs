// SPDX-License-Identifier: AGPL-3.0-only
//! Which messages of a chat are new, on the real library and a node: the number
//! outlives a restart, and only a mark of the chat ends it. The messages of an
//! accepted request are new like any other.

use std::time::Duration;

use pigeon_client::backend::Backends;
use pigeon_client::port::chat::{
    AccountKey, ContactsPort as _, RequestsPort as _, RowKey, ShownFault, TalkPort as _,
};

use super::support::{block_on, node_address, opened, wait_for_message, wait_for_requests};
use super::{acquainted, history, opened_again, sends, texts_of, write_by_name};

/// How long a message may take to arrive.
const ARRIVED: Duration = Duration::from_secs(90);

/// The number of new messages `backends` lists for the chat with `with`.
fn unread(backends: &Backends, with: AccountKey) -> u64 {
    match block_on(backends.chat.chats(None, 0)) {
        Ok(page) => {
            let row = page.rows.iter().find(|row| row.contact.account == with);
            row.map_or_else(|| panic!("the chat is not listed"), |row| row.unread)
        }
        Err(fault) => panic!("the chats were not read: {fault:?}"),
    }
}

/// The newest stored message of the chat of `backends` with `with`.
fn newest(backends: &Backends, with: AccountKey) -> RowKey {
    match block_on(backends.chat.page(with, None)) {
        Ok(slice) => match slice.lines.last() {
            Some(line) => line.row,
            None => panic!("the chat holds no message"),
        },
        Err(fault) => panic!("the history was not read: {fault:?}"),
    }
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn the_number_of_new_messages_outlives_a_restart_and_ends_with_the_mark_of_the_chat() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (dir_b, bruno, _) = opened(&node, "Bruno Diaz");
    let (ada_key, bruno_key) = acquainted(&ada, &bruno);
    let shown = newest(&bruno, ada_key);
    assert_eq!(block_on(bruno.chat.mark_shown(ada_key, shown)), Ok(()));
    assert_eq!(unread(&bruno, ada_key), 0);

    for text in ["one", "two"] {
        sends(&ada, bruno_key, text);
        wait_for_message(&bruno, ada_key, ARRIVED);
    }
    assert_eq!(unread(&bruno, ada_key), 2);
    // A read of the page is no mark, and the number is kept by the profile.
    assert_eq!(history(&bruno, ada_key).len(), 4);
    drop(bruno);
    let bruno = opened_again(dir_b.path(), &node);
    assert_eq!(unread(&bruno, ada_key), 2);

    // The place of a message is known once its page was read.
    let early = block_on(bruno.chat.mark_shown(ada_key, shown));
    assert_eq!(early, Err(ShownFault::UnknownMessage));
    let last = newest(&bruno, ada_key);
    assert_eq!(block_on(bruno.chat.mark_shown(ada_key, last)), Ok(()));
    assert_eq!(unread(&bruno, ada_key), 0);
    // The mark of an older message brings nothing back.
    assert_eq!(block_on(bruno.chat.mark_shown(ada_key, shown)), Ok(()));
    assert_eq!(unread(&bruno, ada_key), 0);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn the_messages_of_an_accepted_request_are_new_until_its_chat_is_marked() {
    let node = node_address();
    let (_dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (_dir_b, bruno, bruno_name) = opened(&node, "Bruno Diaz");
    let bruno_key = write_by_name(&ada, &bruno_name, "one");
    let request = wait_for_requests(&bruno, 1, ARRIVED).remove(0);
    // What the page of the request shows is not marked by it.
    assert_eq!(texts_of(&bruno, request.key()), ["one"]);
    let accepted = block_on(bruno.chat.accept_request(request.key()));
    assert_eq!(accepted.map(|done| done.texts), Ok(1));
    let ada_key = request.account;
    assert_eq!(unread(&bruno, ada_key), 1);

    // The first message after the accept is one more.
    sends(&ada, bruno_key, "two");
    while unread(&bruno, ada_key) < 2 {
        wait_for_message(&bruno, ada_key, ARRIVED);
    }
    assert_eq!(unread(&bruno, ada_key), 2);
    let last = newest(&bruno, ada_key);
    assert_eq!(block_on(bruno.chat.mark_shown(ada_key, last)), Ok(()));
    assert_eq!(unread(&bruno, ada_key), 0);
}
