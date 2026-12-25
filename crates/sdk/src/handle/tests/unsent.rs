// SPDX-License-Identifier: AGPL-3.0-only
//! The unsent texts through the handle (ADR 0021 section 2.6.2, "Unsent"): a text is stored while
//! another call waits for a node, a request in the channel at the end of the handle is served, and
//! every refusal is one typed answer that changes nothing.

mod before_a_read;
mod beside_a_send;
mod ending;
mod refusals;
mod sending;
mod serving;

use pigeon_crypto::mothers;

use super::{
    contact_list::{added, home_with, of},
    fixture::{Home, network},
    usernames::bob,
};
use crate::{
    Profile,
    handle::{
        Handle, OutgoingText, UnsentText,
        command::{Answer, Reply},
        unsent::UnsentRequest,
        wire::Slot,
    },
    identifiers::AccountId,
    messenger::HistoryRowId,
};

/// A home that holds Bob as an accepted contact.
fn home_with_bob() -> Home {
    home_with(|profile| drop(added(profile, mothers::provisioning_b())))
}

/// The account of Bob.
fn bob_id() -> AccountId {
    of(&bob())
}

fn text(text: &str) -> OutgoingText {
    OutgoingText::new(text.as_bytes().to_vec()).unwrap()
}

/// A request to store `words` for Bob, and the end its caller waits on.
fn a_store(words: &str) -> (UnsentRequest, Answer<UnsentText>) {
    let (reply, answer) = Reply::channel();
    let request = UnsentRequest::Store {
        account: Slot::new(bob_id()),
        network: Slot::new(network(b"public")),
        text: Slot::new(text(words)),
        replaces: Slot::new(None),
        reply,
    };
    (request, answer)
}

/// The rows and the texts of Bob that `profile` holds, in their order.
fn stored_in(profile: &Profile) -> Vec<(HistoryRowId, String)> {
    let read = profile.unsent_texts(bob_id().as_crypto()).unwrap();
    assert_eq!(read.unreadable, 0);
    read.texts
        .into_iter()
        .map(|text| {
            let row = HistoryRowId::from_core(text.id());
            (row, String::from_utf8(text.into_text().to_vec()).unwrap())
        })
        .collect()
}

/// The rows and the texts of Bob that `handle` reads, in their order.
async fn read_through(handle: &Handle) -> Vec<(HistoryRowId, String)> {
    let read = handle.unsent_texts(&bob_id()).await.unwrap();
    assert_eq!(read.unreadable(), 0);
    read.texts()
        .iter()
        .map(|text| {
            let words = String::from_utf8(text.text().to_vec()).unwrap();
            (text.history_row(), words)
        })
        .collect()
}
