// SPDX-License-Identifier: AGPL-3.0-only
//! What the receiver does with a refusal for the list of a held contact (ADR 0002 section 2.10,
//! R7 receive side), at its own layer: it asks its class N directory connection for the list of
//! the account the refusal names, opens the blob once more, and that second result is final; a
//! connection that fetches no contact list, a refusal that names no account and a blob that
//! opens leave the blob alone. The scripted handler refuses with `ContactListDue`; the directory
//! is a double that records what it was asked. The cases that need real sessions (a failed or
//! hanging fetch, one fetch per contact per open, what the second open names) are the tests of
//! `receive_fetch.rs` in the sessions of the profile.

use std::{
    future::{Future, ready},
    pin::Pin,
    sync::{Arc, Mutex},
};

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::{account::AccountId, mothers};

use super::doubles::{Fixture, Node, ScriptedOpens, Step};
use crate::{
    error::SdkError,
    own_recheck::OwnListLearner,
    profile::{ContactListLearner, Profile, ReceiveError, ReceiverDirectory},
};

/// A class N directory connection that records the accounts whose list it was asked for and
/// serves each.
struct CountingContacts {
    asked: Arc<Mutex<Vec<AccountId>>>,
}

impl CountingContacts {
    fn serving() -> (Box<Self>, Arc<Mutex<Vec<AccountId>>>) {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let directory = Box::new(Self {
            asked: Arc::clone(&asked),
        });
        (directory, asked)
    }
}

impl OwnListLearner for CountingContacts {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(ready(Ok(())))
    }
}

impl ContactListLearner for CountingContacts {
    fn learn_contact_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        peer: &'call AccountId,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        self.asked.lock().unwrap().push(*peer);
        Box::pin(ready(Ok(())))
    }
}

impl ReceiverDirectory for CountingContacts {
    fn contacts(&mut self) -> Option<&mut dyn ContactListLearner> {
        Some(self)
    }
}

/// A connection that fetches the own list only: it has no duty for a contact's list.
struct OwnListOnly;

impl OwnListLearner for OwnListOnly {
    fn learn_own_list<'call>(
        &'call mut self,
        _profile: &'call Profile,
        _account: &'call Account,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(ready(Ok(())))
    }
}

impl ReceiverDirectory for OwnListOnly {}

/// One that says nothing of its state goes on: the receiver opens another in place of a spent one.
#[test]
fn a_connection_that_tells_no_end_is_not_spent() {
    assert!(!OwnListOnly.is_spent());
}

/// The account of the mother payload `provisioning`.
fn account_of(provisioning: &[u8; 64]) -> AccountId {
    *mothers::Account::of(provisioning).keys().account_id()
}

/// The user accepted `contact`: the list of nobody else is asked for.
fn accept(fixture: &Fixture, contact: &AccountId) {
    let profile = &fixture.scene.profile;
    profile.add_correspondent_crypto(contact).unwrap();
}

const DUE: Step = Step::Refuses(|| ReceiveError::ContactListDue);

#[tokio::test]
async fn a_message_held_for_a_contact_list_triggers_one_fetch_and_opens_on_the_second_route() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a message of a held contact".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let contact = account_of(mothers::provisioning_b());
    accept(&fixture, &contact);
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[DUE, Step::Opens]);
    opens.due_for(&blob, contact);
    let (directory, asked) = CountingContacts::serving();
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(directory);

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_some(), "the second route opened the blob");
    assert_eq!(
        *asked.lock().unwrap(),
        [contact],
        "the list of that contact"
    );
    assert_eq!(opens.times_given(&blob), 2, "opened once more, not twice");
}

#[tokio::test]
async fn a_second_refusal_for_the_list_is_final_and_leaves_the_blob_on_the_node() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a message held again".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[DUE, DUE, Step::Opens]);
    let contact = account_of(mothers::provisioning_b());
    accept(&fixture, &contact);
    opens.due_for(&blob, contact);
    let (directory, asked) = CountingContacts::serving();
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(directory);

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_none());
    assert_eq!(asked.lock().unwrap().len(), 1);
    assert_eq!(opens.times_given(&blob), 2, "never a third route");
    // The refusal is for a local cause, never a verdict on the blob: the node keeps it.
    assert_eq!(node.held(BlobSource::Mailbox), [blob]);
}

#[tokio::test]
async fn a_receiver_whose_connection_fetches_no_contact_list_leaves_the_refused_blob_alone() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a message of a held contact".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[DUE, Step::Opens]);
    opens.due_for(&blob, account_of(mothers::provisioning_b()));
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(Box::new(OwnListOnly));

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_none());
    assert_eq!(
        opens.times_given(&blob),
        1,
        "no second route without a fetch"
    );
    assert_eq!(node.held(BlobSource::Mailbox), [blob], "the node keeps it");
}

#[tokio::test]
async fn a_refusal_that_names_no_account_asks_for_nothing() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"a refusal with no account".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.script(&blob, &[DUE, Step::Opens]);
    let (directory, asked) = CountingContacts::serving();
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(directory);

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_none());
    assert!(asked.lock().unwrap().is_empty());
    assert_eq!(opens.times_given(&blob), 1);
}

#[tokio::test]
async fn a_list_that_is_not_asked_for_is_never_fetched_for_a_blob_that_opens() {
    let fixture = Fixture::new();
    let node = Node::default();
    let blob = b"an ordinary message".to_vec();
    node.put(BlobSource::Mailbox, blob.clone());
    let opens = ScriptedOpens::default();
    opens.due_for(&blob, account_of(mothers::provisioning_b()));
    let (directory, asked) = CountingContacts::serving();
    let mut receiver = fixture
        .receiver_opening(&node, Box::new(opens.clone()))
        .with_directory(directory);

    let returned = receiver.poll().await.unwrap();

    assert!(returned.is_some());
    assert!(asked.lock().unwrap().is_empty(), "nothing was refused");
}
