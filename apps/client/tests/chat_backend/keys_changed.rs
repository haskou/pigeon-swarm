// SPDX-License-Identifier: AGPL-3.0-only
//! An add that is refused because the keys of the account changed, on the real
//! library and a node of its own, by a card and by the entry of a search. The profile holds
//! the person, who is no contact and has no message request; the number is compared
//! before the add, and the same add goes through after it.

use pigeon_client::port::chat::{
    AccountKey, AddAnswer, AddFault, Added, ContactsPort, NumberFault, PastedCard, RequestsPort,
    SearchText, Trust, TypedNumber,
};
use pigeon_sdk::test_support::mark_contact_keys_changed;

use super::node_process::NodeProcess;
use super::support::{
    PASSWORD, Running, add_by_card, block_on, card_of, environment, opened, opened_with_seed,
};
use super::{PROFILE_DATABASE_FILE, opened_again};

/// How the person is found.
#[derive(Debug, Clone, Copy)]
enum By {
    /// By the card.
    Card,
    /// By an entry of a search.
    Entry,
}

/// `ada` presses "Add this contact" once for `account`.
fn add(ada: &Running, by: By, account: AccountKey) -> Result<Added, AddFault> {
    let answer = match by {
        By::Card => block_on(ada.chat.add_card(account)),
        By::Entry => block_on(ada.chat.add_found(account)),
    };
    match answer? {
        AddAnswer::Added(added) => Ok(added),
        AddAnswer::Kept(contact) => panic!("the add did not end: {contact:?}"),
    }
}

/// Reads the card of the person, or searches the username of the person.
fn found(ada: &Running, by: By, card: &str, username: &str) -> AccountKey {
    match by {
        By::Card => {
            let read = block_on(ada.chat.read_card(&PastedCard::new(card.to_owned())));
            assert!(read.is_ok(), "{read:?}");
            read.map(|read| read.account).ok()
        }
        By::Entry => {
            let typed = SearchText::new(username.to_owned());
            let entries = block_on(ada.chat.search(&typed));
            assert!(entries.is_ok(), "{entries:?}");
            entries.ok().and_then(|entries| {
                assert_eq!(entries.len(), 1);
                entries.first().map(|entry| entry.account)
            })
        }
    }
    .unwrap_or_else(|| panic!("nobody was found"))
}

/// Nobody is a contact of `ada` or asked to be one.
fn nobody_is_listed(ada: &Running) {
    let contacts = block_on(ada.chat.contacts(None, 0)).map(|page| page.rows.len());
    assert_eq!(contacts, Ok(0));
    let requests = block_on(ada.chat.requests()).map(|list| list.rows.len());
    assert_eq!(requests, Ok(0));
}

fn an_add_goes_on_after_the_comparison(by: By) {
    let (_server, node) = NodeProcess::busy_identities_and_mailboxes();
    let (dir_a, ada, _) = opened(&node, "Ada Lovelace");
    let (dir_b, bruno, username, seed) = opened_with_seed(&node, "Bruno Diaz");
    let card = card_of(&bruno);
    // Bruno reads the number that both of them have in his own app.
    let at_bruno = add_by_card(&bruno, &card_of(&ada)).number;
    drop(ada);
    drop(bruno);
    // The closed profile of Ada is shown the account of Bruno, and then the same
    // account with another post-quantum key that its identity key signed: what
    // someone who has the identity key can make. A node alone cannot.
    let marked = mark_contact_keys_changed(
        &dir_a.path().join(PROFILE_DATABASE_FILE),
        &dir_b.path().join(PROFILE_DATABASE_FILE),
        PASSWORD.as_bytes(),
        &environment(),
        seed.as_str(),
    );
    if let Err(error) = marked {
        panic!("{error}");
    }
    let ada = opened_again(dir_a.path(), &node);
    nobody_is_listed(&ada);

    let person = found(&ada, by, &card, &username);
    // Before a refusal no number of this person is given.
    let number = || block_on(ada.chat.safety_number(person));
    assert_eq!(number(), Err(NumberFault::NotAContact));
    assert_eq!(add(&ada, by, person).err(), Some(AddFault::KeysToCompare));
    assert_eq!(number().as_ref(), Ok(&at_bruno));

    // A wrong number changes nothing: the add is refused as before.
    let compare = |text: String| block_on(ada.chat.verify(person, &TypedNumber::new(text)));
    assert_eq!(compare("1".repeat(60)), Err(NumberFault::Mismatch));
    assert_eq!(add(&ada, by, person).err(), Some(AddFault::KeysToCompare));

    // Another search or card, and the close of the dialog, keep no account.
    found(&ada, by, &card, &username);
    assert_eq!(number(), Err(NumberFault::NotAContact));
    assert_eq!(add(&ada, by, person).err(), Some(AddFault::KeysToCompare));
    block_on(ada.chat.leave_add());
    assert_eq!(number(), Err(NumberFault::NotAContact));
    assert_eq!(add(&ada, by, person).err(), Some(AddFault::KeysToCompare));

    // The number that Bruno reads out: it matches, and nobody is added by that.
    assert_eq!(compare(at_bruno.groups().join(" ")), Ok(Trust::Verified));
    nobody_is_listed(&ada);

    // The same add goes through now.
    let added = match add(&ada, by, person) {
        Ok(added) => added,
        Err(fault) => panic!("the person was not added: {fault:?}"),
    };
    assert_eq!(added.contact.account, person);
    assert_eq!(added.contact.trust, Trust::Verified);
    let listed = block_on(ada.chat.contacts(None, 0)).map(|page| page.rows.len());
    assert_eq!(listed, Ok(1));
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_card_whose_keys_changed_is_added_after_its_number_was_compared() {
    an_add_goes_on_after_the_comparison(By::Card);
}

#[test]
#[ignore = "needs a node: PIGEON_CLIENT_NODE_FILE"]
fn a_username_whose_keys_changed_is_added_after_its_number_was_compared() {
    an_add_goes_on_after_the_comparison(By::Entry);
}
