// SPDX-License-Identifier: AGPL-3.0-only
//! Flow F29 (e2e/flows.yaml): a user adds a contact by the full handle `name#suffix` (spec 3.6.4).
//! The accounts are real, the node is the real `pigeon-node` binary on the loopback address, and
//! every call is the owned `Handle`'s. The fingerprint check is the safety number: the contact
//! added from the entry shows the same number on both sides, and the typed number verifies it or
//! does not.
//!
//! | test | what it proves |
//! | --- | --- |
//! | `a_handle_found_by_its_full_suffix_is_added_with_the_same_safety_number_on_both_sides` | lookup, add from the entry (unverified), equal numbers, a different number for another pair, verify, message; the contact list row of the contact added from the entry carries its username and the row of a contact added by card carries none |
//! | `a_handle_that_is_not_published_mistyped_or_withdrawn_is_not_offered` | `NotFound` for a name nobody published and for a changed suffix; `Withdrawn` and no search result after a withdrawal, while the contact added before stays verified and reachable and its row keeps the username it was added by |
//! | `a_full_handle_typed_as_text_finds_the_entry_the_name_and_suffix_find_and_adds_it_unverified` | `Handle::find_full_handle`: the canonical text and a spelling that is not canonical reach the entry that `find_username` finds, and the contact added from it is unverified |
//! | `a_typed_text_that_is_no_full_handle_is_refused_at_the_call_and_reaches_no_log` | text with no suffix is refused at the call and no character of it is in the error or the node log (canary with a planted control) |
//! | `a_wrong_typed_number_does_not_verify_and_no_log_shows_a_digit` | the refusal keeps the contact unverified and neither the error, nor the client log, nor the node log shows a digit or the password (canary with a planted control) |
//!
//! Not asserted here: an entry whose identity record does not hash to its account (a forged
//! `AccountHandle` cannot be built outside the sdk; the contact-add tests of the sdk own it), and a
//! replayed old entry (the node tests of the handle store own it).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support::{
    log_capture::Capture,
    networks::network,
    node_process::NodeProcess,
    username::{
        Canary, PASSWORD, Person, account_ids, assert_stored_under, entry_of, found_and_withdrawn,
        lookup, lookup_suffix, publish, roles_of, search, suffix_of,
    },
};
use pigeon_core::{full_handle::FullHandleError, handle_publication::PublicationState};
use pigeon_crypto::handle::index_key::{HandleSuffix, IndexKind};
use pigeon_proto::crockford;
use pigeon_sdk::{
    ContactListPageSize, HandleError, TypedSafetyNumber,
    profile::username::{AccountHandle, HandleLookup},
};

const NAME: &str = "alice";

/// `digits` with its last digit changed.
fn with_last_digit_changed(digits: &str) -> String {
    let (head, last) = digits.split_at(digits.len() - 1);
    let changed = if last == "0" { "1" } else { "0" };
    format!("{head}{changed}")
}

/// The text of the handle `name` of `person` as a user types it: the canonical form and the same
/// with an upper-case name, lower-case symbols, no dashes and whitespace around. The suffix
/// symbols come from the Crockford codec, not from the parser under test.
fn spellings(name: &str, person: &Person) -> [String; 2] {
    let symbols = crockford::encode(&person.id.as_bytes()[..10]);
    let grouped = symbols
        .as_bytes()
        .chunks(4)
        .map(|group| std::str::from_utf8(group).unwrap())
        .collect::<Vec<_>>()
        .join("-");
    [
        format!("{name}#{grouped}"),
        format!("  {}#{}\n", name.to_uppercase(), symbols.to_lowercase()),
    ]
}

/// What `reader` finds under the full handle typed as `typed`.
async fn lookup_typed(
    reader: &Person,
    address: &str,
    typed: &str,
) -> Result<HandleLookup, HandleError> {
    reader
        .handle
        .find_full_handle(&network(), &roles_of(address), typed)
        .await
}

/// The username that the contact list of `reader` shows for the contact `of`: `None` for a
/// contact added with no username.
async fn listed_username(reader: &Person, of: &Person) -> Option<String> {
    let page = reader
        .handle
        .contact_list(None, ContactListPageSize::default())
        .await
        .unwrap();
    let row = page
        .rows()
        .iter()
        .find(|row| row.account_id() == of.id)
        .expect("the contact is listed");
    row.username().map(str::to_owned)
}

/// The one published entry that the typed lookup of `reader` shows.
async fn entry_typed(reader: &Person, address: &str, typed: &str) -> AccountHandle {
    let found = lookup_typed(reader, address, typed).await.unwrap();
    let (published, withdrawn) = found_and_withdrawn(&found);
    assert_eq!(withdrawn.len(), 0, "{typed:?}: {found:?}");
    let [entry] = published.as_slice() else {
        panic!("{typed:?} must show exactly one published account: {found:?}");
    };
    (*entry).clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handle_found_by_its_full_suffix_is_added_with_the_same_safety_number_on_both_sides() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob, mallory) = (
        Person::start(&address).await,
        Person::start(&address).await,
        Person::start(&address).await,
    );
    let published = publish(&alice, &address, NAME, PublicationState::FullHandleOnly)
        .await
        .unwrap();
    assert_stored_under(&published, &[IndexKind::FullHandle]);

    let entry = entry_of(&bob, &address, NAME, &alice).await;
    let listed = search(&bob, &address, NAME).await;
    let added = bob
        .handle
        .add_contact_from_entry(
            &pigeon_sdk::NetworkId::public(),
            &entry,
            &roles_of(&address),
        )
        .await
        .unwrap();

    assert_eq!(entry.account_id, *alice.id.as_bytes());
    assert_eq!(listed.len(), 0, "state 2 is not findable by name");
    assert_eq!(added.account_id(), alice.id);
    assert!(!added.trust().verified() && !added.trust().changed());
    let of_bob = alice
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob.card)
        .await
        .unwrap();
    assert_eq!(
        added.safety_number().digits(),
        of_bob.safety_number().digits()
    );
    assert_eq!(listed_username(&bob, &alice).await.as_deref(), Some(NAME));
    assert_eq!(listed_username(&alice, &bob).await, None);
    let with_mallory = bob
        .handle
        .add_contact(&pigeon_sdk::NetworkId::public(), &mallory.card)
        .await
        .unwrap();
    assert_ne!(
        with_mallory.safety_number().digits(),
        added.safety_number().digits()
    );

    let typed = TypedSafetyNumber::new(added.safety_number().digits()).unwrap();
    bob.handle.verify_contact(&alice.id, typed).await.unwrap();
    assert!(
        bob.handle
            .contact_trust(&alice.id)
            .await
            .unwrap()
            .verified()
    );
    bob.send(&alice.card, b"hello alice").await;
    assert_eq!(alice.next_message().await, b"hello alice");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_handle_that_is_not_published_mistyped_or_withdrawn_is_not_offered() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob, mallory) = (
        Person::start(&address).await,
        Person::start(&address).await,
        Person::start(&address).await,
    );
    publish(&alice, &address, NAME, PublicationState::FindableByName)
        .await
        .unwrap();
    let entry = entry_of(&bob, &address, NAME, &alice).await;
    let added = bob
        .handle
        .add_contact_from_entry(
            &pigeon_sdk::NetworkId::public(),
            &entry,
            &roles_of(&address),
        )
        .await
        .unwrap();
    bob.handle
        .verify_contact(
            &alice.id,
            TypedSafetyNumber::new(added.safety_number().digits()).unwrap(),
        )
        .await
        .unwrap();

    // Nobody published Mallory's handle, and one changed bit of Alice's suffix is another key.
    let unpublished = lookup(&bob, &address, NAME, &mallory).await;
    let mut bytes = *suffix_of(&alice.id).as_bytes();
    bytes[9] ^= 1;
    let mistyped = lookup_suffix(&bob, &address, NAME, HandleSuffix::from_bytes(bytes)).await;
    assert_eq!(unpublished, HandleLookup::NotFound);
    assert_eq!(mistyped, HandleLookup::NotFound);

    // After a withdrawal the key says whose handle it was and offers nothing to add.
    publish(&alice, &address, NAME, PublicationState::NotPublished)
        .await
        .unwrap();
    let withdrawn_lookup = lookup(&bob, &address, NAME, &alice).await;
    let (found, withdrawn) = found_and_withdrawn(&withdrawn_lookup);
    assert_eq!(found.len(), 0);
    assert_eq!(account_ids(withdrawn), [*alice.id.as_bytes()]);
    let listed = search(&bob, &address, NAME).await;
    assert_eq!(listed.len(), 0);

    // The contact added before is pinned by its account: the handle is only a label, which the
    // withdrawal does not change.
    assert!(
        bob.handle
            .contact_trust(&alice.id)
            .await
            .unwrap()
            .verified()
    );
    assert_eq!(listed_username(&bob, &alice).await.as_deref(), Some(NAME));
    bob.send(&alice.card, b"still reachable").await;
    assert_eq!(alice.next_message().await, b"still reachable");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_handle_typed_as_text_finds_the_entry_the_name_and_suffix_find_and_adds_it_unverified()
 {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (Person::start(&address).await, Person::start(&address).await);
    publish(&alice, &address, NAME, PublicationState::FullHandleOnly)
        .await
        .unwrap();
    let expected = entry_of(&bob, &address, NAME, &alice).await;

    let mut entries = Vec::new();
    for text in spellings(NAME, &alice) {
        entries.push(entry_typed(&bob, &address, &text).await);
    }
    let added = bob
        .handle
        .add_contact_from_entry(
            &pigeon_sdk::NetworkId::public(),
            &entries[0],
            &roles_of(&address),
        )
        .await
        .unwrap();

    assert!(entries.iter().all(|entry| *entry == expected));
    assert_eq!(added.account_id(), alice.id);
    assert!(!added.trust().verified() && !added.trust().changed());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_typed_text_that_is_no_full_handle_is_refused_at_the_call_and_reaches_no_log() {
    let (node, address) = NodeProcess::busy_identities_and_mailboxes();
    let bob = Person::start(&address).await;
    let typed = format!("{NAME}\u{416}marker-9f3a");

    let refused = lookup_typed(&bob, &address, &typed).await;

    let Err(error) = refused else {
        panic!("a text with no suffix must be refused");
    };
    assert!(
        matches!(&error, HandleError::FullHandle(FullHandleError::MissingTag)),
        "{error:?}"
    );
    let canary = Canary::new(&["marker-9f3a"]);
    canary.assert_clean(&format!("{error} {error:?}"), "the refusal");
    let node_log = String::from_utf8_lossy(&node.log_bytes()).into_owned();
    canary.assert_clean(&node_log, "the node log");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_typed_number_does_not_verify_and_no_log_shows_a_digit() {
    let capture = Capture::install();
    let (node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (Person::start(&address).await, Person::start(&address).await);
    publish(&alice, &address, NAME, PublicationState::FullHandleOnly)
        .await
        .unwrap();
    let entry = entry_of(&bob, &address, NAME, &alice).await;
    let added = bob
        .handle
        .add_contact_from_entry(
            &pigeon_sdk::NetworkId::public(),
            &entry,
            &roles_of(&address),
        )
        .await
        .unwrap();
    let digits = added.safety_number().digits().to_owned();
    let wrong = with_last_digit_changed(&digits);

    let refused = bob
        .handle
        .verify_contact(&alice.id, TypedSafetyNumber::new(&wrong).unwrap())
        .await;

    let Err(error) = refused else {
        panic!("a wrong number must not verify the contact");
    };
    assert!(matches!(error, HandleError::Trust(_)), "{error:?}");
    assert!(
        !bob.handle
            .contact_trust(&alice.id)
            .await
            .unwrap()
            .verified()
    );
    let password = String::from_utf8(PASSWORD.to_vec()).unwrap();
    let secrets = [digits.as_str(), wrong.as_str(), password.as_str()];
    let canary = Canary::new(&secrets);
    canary.assert_clean(&format!("{error} {error:?}"), "the error");
    canary.assert_clean(&capture.text(), "the client log");
    let node_log = String::from_utf8_lossy(&node.log_bytes()).into_owned();
    canary.assert_clean(&node_log, "the node log");
    canary.assert_clean(&node.error_output(), "the node error output");
}
