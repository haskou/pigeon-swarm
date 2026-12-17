// SPDX-License-Identifier: AGPL-3.0-only
//! The local name of a contact never leaves the device: no row but its own holds it and no
//! message the contact opens does (ADR 0011 section 2.6.7). The delete of the contact removes it
//! with every other family, held in `contact_deletion.rs`. Real profiles and sessions; only the
//! directory is a double.

use pigeon_store::local_names::{self, LocalName};

use super::{outbox::send_queued, *};

const LABEL: &str = "Zq-label-8841-for-the-user-only";

fn label() -> LocalName {
    LocalName::new(LABEL).unwrap()
}

/// The record names of every row that holds the bytes of `LABEL` in its name or its value.
fn rows_holding_the_label(owner: &Party) -> Vec<String> {
    let database = &owner.profile.database;
    database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .filter(|name| {
            let value = database.get(name).unwrap().unwrap();
            name.contains(LABEL) || contains(&value, LABEL.as_bytes())
        })
        .collect()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The text of a message that a party opened.
fn text_of(received: Received) -> Vec<u8> {
    match received {
        Received::Message(text, ..) | Received::Unconfirmed(text) => text.to_vec(),
        Received::Control => panic!("a control message holds no text"),
    }
}

#[tokio::test]
async fn a_local_name_is_in_no_row_but_its_own_and_in_no_message_the_contact_opens_after_it() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let first = send_queued(&alice, &mut bob, b"the first message").await.0;
    open(&bob, &first.unwrap()).unwrap();
    alice
        .profile
        .set_contact_local_name(&bob.account_id(), &label())
        .unwrap();

    let (sealed, _) = send_queued(&alice, &mut bob, b"a message after the name").await;

    assert_eq!(
        rows_holding_the_label(&alice),
        [local_names::record_name(&bob.account_id())],
        "the one row of the name: no outbox copy, no history row, no record"
    );
    let received = text_of(open(&bob, &sealed.unwrap()).unwrap());
    assert_eq!(received, b"a message after the name");
    assert!(!contains(&received, LABEL.as_bytes()));
}
