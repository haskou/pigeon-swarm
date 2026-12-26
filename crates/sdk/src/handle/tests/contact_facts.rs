// SPDX-License-Identifier: AGPL-3.0-only
//! What a row of the contact list says of its contact besides the names and the trust state: how it
//! was added and whether a text of it was stored on this device. The user adds, accepts and writes
//! through the owned handle over a real profile file, each row is read again after the profile was
//! opened anew, and the node is the connector double, which serves the records of the account and
//! no key bundle: an accept or a send ends at the bundle, after the account was accepted.

use pigeon_core::outbox::MessageId;
use pigeon_crypto::mothers;
use pigeon_proto::directory::RecordKind;

use super::{
    changed_lookup::entry_of,
    changed_request::requests_and_contacts,
    contact_list::{added, home_with, of, running},
    fixture::{Home, card_of, network, roles, split_roles, within},
    message_requests::{FIRST_SEEN, requested},
    net::Script,
};
use crate::{
    Profile,
    handle::{
        ContactAddedBy, ContactHasWritten, ContactListPage, ContactListPageSize, ContactRow,
        Handle, OutgoingText,
    },
    test_profile_net::Peer,
};

/// What a row says of its contact.
type Facts = (ContactAddedBy, ContactHasWritten);

/// The four actions of the user that accept an account.
#[derive(Clone, Copy, Debug)]
enum Act {
    Card,
    Entry,
    Accept,
    FirstSend,
}

impl Act {
    async fn run(self, handle: &Handle, peer: &Peer) {
        let card = card_of(&peer.account_id());
        match self {
            Self::Card => {
                within(handle.add_contact(&crate::NetworkId::public(), &card))
                    .await
                    .unwrap();
            }
            Self::Entry => {
                within(handle.add_contact_from_entry(
                    &crate::NetworkId::public(),
                    &entry_of(peer),
                    &roles(),
                ))
                .await
                .unwrap();
            }
            Self::Accept | Self::FirstSend => {
                let public = network(b"public");
                let receiver = within(handle.publish_inbox(&public, &split_roles()))
                    .await
                    .unwrap();
                if matches!(self, Self::Accept) {
                    let _ends_at_the_bundle = within(handle.accept(receiver, &card, &public)).await;
                } else {
                    let text = OutgoingText::new(b"hello".to_vec()).unwrap();
                    let _ends_at_the_bundle =
                        within(handle.send(receiver, &card, &public, text)).await;
                }
            }
        }
    }
}

/// What the account did before the user acted.
#[derive(Clone, Copy, Debug)]
enum Before {
    Nothing,
    Asked,
    AskedWithAText,
}

/// The `IdentityDoc` and the `DeviceList` of an account. A signature is randomized, so an account
/// has one pair in a test: another pair of the same version is a conflict.
type Records = (Vec<u8>, Vec<u8>);

/// The records that the profile holds for `peer`.
fn held_records(profile: &Profile, peer: &Peer) -> Records {
    let held = profile.contact_crypto(&peer.account_id()).unwrap().unwrap();
    (
        held.identity_doc_bytes().to_vec(),
        held.device_list_bytes().to_vec(),
    )
}

/// The records that `peer` signs, which no profile holds yet.
fn signed_records(peer: &Peer) -> Records {
    let served = peer.served(1);
    (served.identity_doc, served.device_list)
}

/// The node of `script` serves the records of `peer`.
fn serve(script: &Script, peer: &Peer, (doc, list): &Records) {
    let account = *peer.account_id().as_bytes();
    script.serve_names();
    script
        .names
        .serve(account, RecordKind::IdentityDoc, doc.clone());
    script
        .names
        .serve(account, RecordKind::DeviceList, list.clone());
}

async fn list(handle: &Handle) -> ContactListPage {
    within(handle.contact_list(None, ContactListPageSize::default()))
        .await
        .unwrap()
}

/// What the one row of the list, which is the one of `peer`, says.
async fn facts_of(handle: &Handle, peer: &Peer) -> Facts {
    let page = list(handle).await;
    let [row] = page.rows() else {
        panic!("one row was expected, {} are listed", page.rows().len());
    };
    assert_eq!(row.account_id(), of(peer));
    assert_eq!(page.unreadable(), 0);
    (row.added_by(), row.has_written())
}

async fn closed(handle: Handle) {
    within(handle.close()).await.unwrap();
}

/// What the row of an account says after `before` and `act`, with the profile opened anew.
async fn facts_after(before: Before, act: Act) -> Facts {
    let mut asked = None;
    let home = home_with(|profile| {
        if matches!(before, Before::Nothing) {
            let peer = Peer::new(mothers::provisioning_b());
            let records = signed_records(&peer);
            asked = Some((peer, records));
            return;
        }
        let peer = requested(profile, mothers::provisioning_b(), FIRST_SEEN);
        if matches!(before, Before::AskedWithAText) {
            let account = peer.account_id();
            assert!(profile.keep_request_text_for_a_test(&account, (1, b"may I?"), true));
        }
        let records = held_records(profile, &peer);
        asked = Some((peer, records));
    });
    let (peer, records) = asked.unwrap();
    let (handle, script) = running(&home).await;
    serve(&script, &peer, &records);

    act.run(&handle, &peer).await;

    let at_once = facts_of(&handle, &peer).await;
    closed(handle).await;
    let (handle, _script) = running(&home).await;
    let after_a_reopen = facts_of(&handle, &peer).await;
    closed(handle).await;
    assert_eq!(at_once, after_a_reopen, "{before:?}, {act:?}");
    after_a_reopen
}

#[tokio::test]
async fn a_contact_added_by_its_card_says_card_and_that_no_text_is_stored() {
    let facts = Box::pin(within(facts_after(Before::Nothing, Act::Card))).await;

    assert_eq!(facts, (ContactAddedBy::Card, ContactHasWritten::NoneStored));
}

#[tokio::test]
async fn a_contact_added_from_a_lookup_says_username_and_that_no_text_is_stored() {
    let facts = Box::pin(within(facts_after(Before::Nothing, Act::Entry))).await;

    assert_eq!(
        facts,
        (ContactAddedBy::Username, ContactHasWritten::NoneStored)
    );
}

#[tokio::test]
async fn an_account_the_user_wrote_to_first_says_not_known() {
    let facts = Box::pin(within(facts_after(Before::Nothing, Act::FirstSend))).await;

    assert_eq!(
        facts,
        (ContactAddedBy::NotKnown, ContactHasWritten::NotKnown)
    );
}

#[tokio::test]
async fn accept_with_a_text_says_yes() {
    for act in [Act::Accept, Act::FirstSend] {
        let facts = Box::pin(within(facts_after(Before::AskedWithAText, act))).await;

        assert_eq!(facts, (ContactAddedBy::Request, ContactHasWritten::Yes));
    }
}

#[tokio::test]
async fn accept_without_a_text_says_not_known() {
    for act in [Act::Accept, Act::FirstSend] {
        let facts = Box::pin(within(facts_after(Before::Asked, act))).await;

        assert_eq!(
            facts,
            (ContactAddedBy::Request, ContactHasWritten::NotKnown),
            "{act:?}"
        );
    }
}

#[tokio::test]
async fn an_account_that_asked_and_is_added_says_what_the_user_did() {
    for (act, added_by) in [
        (Act::Card, ContactAddedBy::Card),
        (Act::Entry, ContactAddedBy::Username),
    ] {
        let with_a_text = Box::pin(within(facts_after(Before::AskedWithAText, act))).await;
        let without = Box::pin(within(facts_after(Before::Asked, act))).await;

        assert_eq!(with_a_text, (added_by, ContactHasWritten::Yes));
        assert_eq!(without, (added_by, ContactHasWritten::NoneStored));
    }
}

#[tokio::test]
async fn a_request_says_nothing_before_acceptance() {
    let mut asked = None;
    let home = home_with(|profile| {
        let bob = requested(profile, mothers::provisioning_b(), FIRST_SEEN);
        let account = bob.account_id();
        assert!(profile.keep_request_text_for_a_test(&account, (1, b"may I?"), true));
        assert!(!profile.is_correspondent_crypto(&account).unwrap());
        assert!(!profile.heard_from_for_a_test(&account));
        asked = Some(bob);
    });
    within(async {
        let (handle, _script) = running(&home).await;
        assert_eq!(requests_and_contacts(&handle).await, (1, 0));
    })
    .await;

    let profile = home.reopened().await;
    let account = asked.unwrap().account_id();
    assert!(!profile.is_correspondent_crypto(&account).unwrap());
    assert!(!profile.heard_from_for_a_test(&account));
}

/// `peer` writes `text` to the user of `profile`, as an accepted contact that a fetched list names.
fn receives(profile: &Profile, peer: &Peer, number: u8) {
    let id = MessageId::from_bytes([number; 16]);
    assert!(profile.receive_text_for_a_test(&peer.account_id(), id, b"hello"));
}

#[tokio::test]
async fn deleted_and_added_again_starts_anew() {
    Box::pin(within(async {
        let home = Home::new();
        let bob = Peer::new(mothers::provisioning_b());
        let records = signed_records(&bob);
        let (handle, script) = running(&home).await;
        serve(&script, &bob, &records);
        Act::Card.run(&handle, &bob).await;
        closed(handle).await;
        receives(&home.reopened().await, &bob, 1);
        let (handle, script) = running(&home).await;
        serve(&script, &bob, &records);
        assert_eq!(
            facts_of(&handle, &bob).await,
            (ContactAddedBy::Card, ContactHasWritten::Yes)
        );

        within(handle.delete_contact(&of(&bob))).await.unwrap();
        Act::Entry.run(&handle, &bob).await;

        assert_eq!(
            facts_of(&handle, &bob).await,
            (ContactAddedBy::Username, ContactHasWritten::NoneStored)
        );
        closed(handle).await;
        receives(&home.reopened().await, &bob, 2);
        let (handle, _script) = running(&home).await;
        assert_eq!(
            facts_of(&handle, &bob).await,
            (ContactAddedBy::Username, ContactHasWritten::Yes)
        );
        closed(handle).await;
    }))
    .await;
}

#[tokio::test]
async fn a_damaged_mark_hides_one_row_and_is_counted() {
    let mut others = Vec::new();
    let home = home_with(|profile| {
        let bob = added(profile, mothers::provisioning_b());
        profile.damage_heard_from_mark_for_tests(&bob.account_id());
        for seed in [mothers::provisioning_c(), mothers::provisioning_d()] {
            others.push(of(&added(profile, seed)));
        }
    });
    within(async {
        let (handle, _script) = running(&home).await;

        let page = list(&handle).await;

        let mut listed: Vec<_> = page.rows().iter().map(ContactRow::account_id).collect();
        listed.sort_by_key(|account| *account.as_bytes());
        others.sort_by_key(|account| *account.as_bytes());
        assert_eq!(listed, others);
        assert_eq!(page.unreadable(), 1);
    })
    .await;
}
