// SPDX-License-Identifier: AGPL-3.0-only
//! The names that are compared with one another, on the real library: they are
//! those the rows show, they are read once, and every change of one is told with
//! no new question.

use std::sync::Arc;
use std::time::{Duration, Instant};

use pigeon_client::backend::Backends;
use pigeon_client::port::chat::{
    AccountKey, ChatEvent, ContactsPort as _, KnownNames, LocalNameText, NamedAccount,
    SessionPort as _, StoredPort as _,
};

use super::node_process::NodeProcess;
use super::support::{add_by_card, block_on, block_on_for, card_of, opened};
use super::{add_by_name, listed_name};

/// How long a change of a name may take to be told.
const TOLD_WAIT: Duration = Duration::from_secs(60);

/// The entry of the contact `account` in `known`.
fn entry(known: &KnownNames, account: AccountKey) -> Option<&NamedAccount> {
    known.contacts.iter().find(|named| named.account == account)
}

/// The next names that `is` holds for, as the runtime tells them.
#[track_caller]
fn told_until(backends: &Backends, is: impl Fn(&KnownNames) -> bool) -> Arc<KnownNames> {
    let deadline = Instant::now() + TOLD_WAIT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut next = backends.chat.next_event();
        match block_on_for(next.as_mut(), left) {
            Some(Some(ChatEvent::NamesChanged(known))) if is(&known) => return known,
            Some(Some(_)) => {}
            Some(None) | None => panic!("no such names were told"),
        }
    }
}

/// Whether the names of the contacts `one` and `other` share a long text.
fn look_equal(known: &KnownNames, one: AccountKey, other: AccountKey) -> bool {
    let texts = |account| entry(known, account).map(|named| named.texts.for_warning());
    let (Some(one), Some(other)) = (texts(one), texts(other)) else {
        return false;
    };
    one.iter().any(|text| other.contains(text))
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn the_compared_names_are_those_of_the_rows_and_every_change_is_told() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    // The name of Cy is in the form of an account number, so it is no name.
    let (_dir_a, ada, _) = opened(&address, "Ada Lovelace");
    let (_dir_b, bruno, _) = opened(&address, "Bruno Diaz");
    let (_dir_c, _cy, cy_name) = opened(&address, "K7Q2 M9XD 3F6T HW48");
    let bruno_key = add_by_card(&ada, &card_of(&bruno)).contact.account;

    let first = block_on(ada.chat.known_names());
    assert!(first.whole);
    assert_eq!(first.contacts.len(), 1);
    let own = first.own.as_ref().map(|own| own.shown.text().to_owned());
    assert_eq!(own.as_deref(), Some("Ada Lovelace"));

    // A contact that is added is told, by the name of its row.
    let cy_key = add_by_name(&ada, &cy_name);
    let known = told_until(&ada, |known| entry(known, cy_key).is_some());
    for account in [bruno_key, cy_key] {
        let named = entry(&known, account).map(|named| named.shown.text().to_owned());
        assert_eq!(named, listed_name(&ada, account));
        assert_ne!(named.as_deref(), Some("K7Q2 M9XD 3F6T HW48"));
    }
    assert!(!look_equal(&known, bruno_key, cy_key));

    // An alias like the name of another contact, and the name under it.
    let alias = LocalNameText::new("bruno diaz".to_owned());
    assert_eq!(block_on(ada.chat.set_alias(cy_key, &alias)), Ok(()));
    let known = told_until(&ada, |known| {
        entry(known, cy_key).is_some_and(|named| named.chosen.is_some())
    });
    assert!(look_equal(&known, bruno_key, cy_key));

    assert_eq!(block_on(ada.chat.clear_alias(cy_key)), Ok(()));
    let known = told_until(&ada, |known| {
        entry(known, cy_key).is_some_and(|named| named.chosen.is_none())
    });
    assert!(!look_equal(&known, bruno_key, cy_key));

    // A contact that is deleted is compared no more, and a new question reads
    // nothing: it gives what was told last.
    assert_eq!(block_on(ada.chat.delete_contact(cy_key)), Ok(()));
    let known = told_until(&ada, |known| entry(known, cy_key).is_none());
    assert_eq!(block_on(ada.chat.known_names()), known);
}
