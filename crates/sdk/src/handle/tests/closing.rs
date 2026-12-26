// SPDX-License-Identifier: AGPL-3.0-only
//! A close waits for no node (ADR 0028 section 2.9, "Caller cancels"): whatever command runs, every
//! dial and request of the owner thread that waits for a node ends when the handle closes, no new
//! one starts, and the command then runs to its end as it does with a node that is gone. The gate
//! of the double is never opened before the close ended: a node that answered would prove nothing.

pub(super) mod held_mesh;
mod reads;
mod requests;
mod rotation;
pub(super) mod text;

use pigeon_core::outbox::{MessageId as CoreMessageId, state::DeliveryState as CoreState};
use pigeon_crypto::{clock::timeout, mothers};
use pigeon_platform::timer::TokioTimer;
use pigeon_proto::directory::RecordKind;

use self::held_mesh::{Held, Holds, handle_over};
use super::{
    contact_list::{added, home_with, of},
    fixture::{Home, card_of, network, roles, start, until, within},
    message_requests::{FIRST_SEEN, requested},
    net::{Lookup, LookupUse, OpensAtTheEnd, Script},
    usernames::{bob, found_bob, scene},
};
use crate::{
    ContactCard, MessageRequestText, Profile,
    error::SdkError,
    handle::{
        ContactListPageSize, ContactRow, Handle, HandleError, MessageRequestPageSize, OutgoingText,
    },
    identifiers::AccountId,
    messenger::Delivery,
    test_profile_net::{ADDRESS_TWO, Peer, address},
    test_support::mesh::{Ask, Mesh},
};
use std::{sync::Arc, time::Duration};

/// The longest a close may take, whatever a node does (ADR 0028 section 2.9, "The lock bound").
const LOCK_BOUND: Duration = Duration::from_secs(5);

/// Closes `handle`, whose command waits for a node that never answers.
async fn closes_in_time(handle: &Handle) {
    timeout(&TokioTimer, LOCK_BOUND, handle.close())
        .await
        .expect("the close waited for a node")
        .unwrap();
}

/// Whether a command ended as it does with a node that is gone.
pub(super) fn is_a_lost_node<T>(answer: &Result<T, HandleError>) -> bool {
    matches!(answer, Err(HandleError::Sdk(SdkError::Transport(_))))
}

/// Waits until a directory dial beside the `before` waits at the gate.
async fn until_a_dial(script: &Script, before: usize) {
    until(|| Script::count(&script.directory_connects) == before + 1).await;
}

/// The card of `account` at the nodes 1 to `nodes`. The first holds the mailbox and is not asked
/// for the records of the account; the others are its intro nodes.
fn card_at(account: &Peer, nodes: u8) -> ContactCard {
    let addresses: Vec<String> = (1..=nodes).map(address).collect();
    ContactCard::new_crypto(&account.account_id(), &addresses).unwrap()
}

#[tokio::test]
async fn a_close_does_not_wait_for_the_silent_nodes_of_an_add() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_directory();
        let _open = OpensAtTheEnd(&script.directory_gate);

        let add = handle.add_contact(&crate::NetworkId::public(), &card_at(&bob(), 3));
        until(|| Script::count(&script.directory_connects) == 2).await;
        closes_in_time(&handle).await;

        let answer = add.await;
        assert!(is_a_lost_node(&answer), "{:?}", answer.err());
        assert_eq!(script.names.requests(), Vec::<&str>::new());
    })
    .await;
}

#[tokio::test]
async fn a_close_does_not_wait_for_the_silent_node_of_an_add_from_an_entry() {
    Box::pin(within(async {
        let scene = scene().await;
        let entry = found_bob(&scene, &bob()).await;
        let before = Script::count(&scene.script.directory_connects);
        let asked = scene.script.names.requests().len();
        scene.script.hold_directory();
        let _open = OpensAtTheEnd(&scene.script.directory_gate);

        let add =
            scene
                .handle
                .add_contact_from_entry(&crate::NetworkId::public(), &entry, &roles());
        until_a_dial(&scene.script, before).await;
        closes_in_time(&scene.handle).await;

        let answer = add.await;
        assert!(is_a_lost_node(&answer), "{:?}", answer.err());
        assert_eq!(scene.script.names.requests().len(), asked, "no request");
    }))
    .await;
}

#[tokio::test]
async fn a_close_does_not_wait_for_the_silent_node_of_a_confirm_and_dials_no_other() {
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let handle = start(&home, &script).await;
        script.hold_directory();
        let _open = OpensAtTheEnd(&script.directory_gate);

        let confirm = handle.confirm_senders(&crate::NetworkId::public(), &card_at(&bob(), 3));
        until_a_dial(&script, 0).await;
        closes_in_time(&handle).await;

        let answer = confirm.await;
        assert!(is_a_lost_node(&answer), "{:?}", answer.err());
        assert_eq!(
            Script::count(&script.directory_connects),
            1,
            "the second intro node was not dialled after the request to close"
        );
    })
    .await;
}

/// A home that holds Bob as an accepted contact.
fn home_with_bob() -> Home {
    home_with(|profile| drop(added(profile, mothers::provisioning_b())))
}

/// The id of the copy that waits in the outbox of the resend.
const COPY: [u8; 16] = [3; 16];

/// A home that holds Bob as an accepted contact with one copy that no node took.
fn home_with_a_queued_copy() -> Home {
    home_with(|profile| {
        let bob = added(profile, mothers::provisioning_b());
        let device = profile
            .contact_crypto(&bob.account_id())
            .unwrap()
            .unwrap()
            .active_holders()[0];
        let now = profile.outbox_now().unwrap();
        profile.plant_queued_copy_for_tests(&device, CoreMessageId::from_bytes(COPY), now);
    })
}

#[tokio::test]
async fn a_close_does_not_wait_for_the_silent_node_of_a_resend_and_the_copy_stays_queued() {
    within(async {
        let (home, script) = (home_with_a_queued_copy(), Script::new());
        let handle = start(&home, &script).await;
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let before = Script::count(&script.directory_connects);
        let bob = bob().account_id();
        script.hold_directory();
        let _open = OpensAtTheEnd(&script.directory_gate);

        let resend = handle.resend_queued(
            receiver,
            &AccountId::from_crypto(bob),
            &card_of(&bob),
            &public,
        );
        until_a_dial(&script, before).await;
        closes_in_time(&handle).await;

        let answer = resend.await;
        assert!(is_a_lost_node(&answer), "{:?}", answer.err());
        let profile = home.reopened().await;
        let state = profile
            .copy_state(&CoreMessageId::from_bytes(COPY))
            .unwrap();
        assert!(matches!(state, Some(CoreState::Queued(_))), "{state:?}");
    })
    .await;
}

#[tokio::test]
async fn a_close_does_not_wait_for_the_silent_node_of_a_send_and_the_text_is_kept() {
    within(async {
        let (home, script) = (home_with_bob(), Script::new());
        let handle = start(&home, &script).await;
        let public = network(b"public");
        let receiver = handle.publish_inbox(&public, &roles()).await.unwrap();
        let before = Script::count(&script.directory_connects);
        script.hold_directory();
        let _open = OpensAtTheEnd(&script.directory_gate);

        let send = handle.send(
            receiver,
            &card_at(&bob(), 2),
            &public,
            OutgoingText::new(b"hello".to_vec()).unwrap(),
        );
        until_a_dial(&script, before).await;
        closes_in_time(&handle).await;

        let report = send.await.expect("the text of an accepted contact is kept");
        assert!(
            matches!(report.devices(), [(_, Delivery::Queued)]),
            "{report:?}"
        );
        assert_eq!(Script::count(&script.directory_connects), before + 1);
    })
    .await;
}

/// What a front end reads of the open requests: who, since when, and the texts.
type Requests = Vec<(AccountId, u64, Option<String>, Vec<(u64, Vec<u8>)>)>;

async fn requests_of(handle: &Handle) -> Requests {
    let size = MessageRequestPageSize::new(10).unwrap();
    let page = handle.message_requests(None, size).await.unwrap();
    let mut requests = Vec::new();
    for row in page.rows() {
        let texts = handle
            .message_request_texts(&row.account_id())
            .await
            .unwrap()
            .into_texts()
            .into_iter()
            .map(|text| {
                let at = text.time_ms();
                (at, MessageRequestText::into_text(text).to_vec())
            })
            .collect();
        requests.push((
            row.account_id(),
            row.first_seen(),
            row.display_name().map(str::to_owned),
            texts,
        ));
    }
    requests
}

/// The accounts the list of contacts names.
async fn contacts_of(handle: &Handle) -> Vec<AccountId> {
    let size = ContactListPageSize::new(10).unwrap();
    let page = handle.contact_list(None, size).await.unwrap();
    page.rows().iter().map(ContactRow::account_id).collect()
}

/// Whether `profile` holds a contact record, an acceptance or kept nodes of `peer`.
fn holds(profile: &Profile, peer: &Peer) -> (bool, bool, bool) {
    let id = peer.account_id();
    (
        profile.contact_crypto(&id).unwrap().is_some(),
        profile.is_correspondent_crypto(&id).unwrap(),
        profile.kept_nodes_of_contact(&id).unwrap().is_some(),
    )
}

#[tokio::test]
async fn an_add_and_a_confirm_that_a_close_ended_stored_nothing_and_a_request_is_as_it_was() {
    within(async {
        let mut carol = None;
        let home = home_with(|profile| {
            let peer = requested(profile, mothers::provisioning_c(), FIRST_SEEN);
            assert!(profile.keep_request_text_for_a_test(
                &peer.account_id(),
                (1_000, b"hello".as_slice()),
                true
            ));
            carol = Some(peer);
        });
        let (carol, stranger) = (carol.unwrap(), bob());
        let before = {
            let handle = start(&home, &Script::new()).await;
            let before = requests_of(&handle).await;
            handle.close().await.unwrap();
            before
        };
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].3, [(1_000, b"hello".to_vec())]);

        for peer in [&stranger, &carol] {
            for adds in [true, false] {
                let script = Script::new();
                let handle = start(&home, &script).await;
                script.hold_directory();
                let _open = OpensAtTheEnd(&script.directory_gate);
                let card = card_at(peer, 2);
                if adds {
                    let add = handle.add_contact(&crate::NetworkId::public(), &card);
                    until_a_dial(&script, 0).await;
                    closes_in_time(&handle).await;
                    assert!(is_a_lost_node(&add.await));
                } else {
                    let confirm = handle.confirm_senders(&crate::NetworkId::public(), &card);
                    until_a_dial(&script, 0).await;
                    closes_in_time(&handle).await;
                    assert!(is_a_lost_node(&confirm.await));
                }
            }
        }

        {
            let profile = home.reopened().await;
            assert_eq!(holds(&profile, &stranger), (false, false, false));
            // The first message of Carol stored her contact record; nothing accepted her.
            assert_eq!(holds(&profile, &carol), (true, false, false));
        }
        let handle = start(&home, &Script::new()).await;
        assert_eq!(contacts_of(&handle).await, []);
        assert_eq!(requests_of(&handle).await, before);
        assert_eq!(before[0].0, of(&carol));
        handle.close().await.unwrap();
    })
    .await;
}

/// The last answer of the add and the request to close are there at the same poll: the answer is
/// used, and the add is stored whole.
#[tokio::test]
async fn an_add_whose_last_answer_is_there_when_the_close_comes_is_stored_whole() {
    /// The identity document and the device list.
    const REQUESTS: usize = 2;
    within(async {
        let (home, script) = (Home::new(), Script::new());
        let bob = bob();
        let served = bob.served(1);
        let account = *bob.account_id().as_bytes();
        let names = &script.names;
        script.serve_names();
        names.serve(account, RecordKind::IdentityDoc, served.identity_doc);
        names.serve(account, RecordKind::DeviceList, served.device_list);
        let handle = start(&home, &script).await;
        let closing = handle.clone();
        names.before_the_answer(REQUESTS, move || drop(closing.close()));

        let answer = handle
            .add_contact(&crate::NetworkId::public(), &card_at(&bob, 2))
            .await;

        assert!(answer.is_ok(), "{:?}", answer.err());
        assert_eq!(names.requests(), ["fetch"; REQUESTS], "all it asks");
        closes_in_time(&handle).await;
        let profile = home.reopened().await;
        assert_eq!(holds(&profile, &bob), (true, true, true));
    })
    .await;
}

/// The add asks its intro nodes at once. One had served both records when the close ended the dial
/// of the other: the contact is stored whole, unverified, with the node that answered only.
#[tokio::test]
async fn an_add_that_one_node_had_answered_is_stored_whole_when_a_close_ends_the_other() {
    within(async {
        let (home, mesh, bob) = (Home::new(), Mesh::default(), bob());
        let (served, account) = (bob.served(1), bob.account_id());
        mesh.serve_records(*account.as_bytes(), served.identity_doc, served.device_list);
        let gate = Holds::of(Held::DirectoryDialsTo(ADDRESS_TWO));
        gate.hold();
        let _open = OpensAtTheEnd(&gate.gate);
        let handle = handle_over(&home, &mesh, &gate).await;
        let last_ask = (address(3), Ask::List(*account.as_bytes()));

        let add = handle.add_contact(&crate::NetworkId::public(), &card_at(&bob, 3));
        until(|| gate.waiting() == 1 && mesh.asks().contains(&last_ask)).await;
        closes_in_time(&handle).await;

        let answer = add.await;
        assert!(answer.is_ok(), "{:?}", answer.err());
        let profile = home.reopened().await;
        assert_eq!(holds(&profile, &bob), (true, true, true));
        assert!(!profile.contact_trust_crypto(&account).unwrap().verified());
        let kept = profile.kept_nodes_of_contact(&account).unwrap().unwrap();
        let kept: Vec<&str> = kept.node_addresses().collect();
        assert_eq!(kept, [address(3)], "the node that answered");
    })
    .await;
}

/// Opens the blocking lookup when it goes out of scope, as [`OpensAtTheEnd`] does for a gate.
struct EndsTheLookup(Arc<Lookup>);

impl Drop for EndsTheLookup {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// The dial of a command started a name lookup, which blocks a thread that nothing can cancel: the
/// owner thread ends without it, and the file is free while the lookup still blocks.
async fn a_close_leaves_the_lookup_behind(used: LookupUse) {
    let (home, script) = (Home::new(), Script::new());
    let lookup = Lookup::new(used);
    script.look_up_with(&lookup);
    let handle = start(&home, &script).await;
    let ends = EndsTheLookup(Arc::clone(&lookup));

    let add = handle.add_contact(&crate::NetworkId::public(), &card_of(&bob().account_id()));
    until(|| lookup.has_started()).await;
    let add = match used {
        LookupUse::Awaited => Some(add),
        LookupUse::LeftBehind => {
            assert!(is_a_lost_node(&add.await), "the dial failed at once");
            None
        }
    };
    closes_in_time(&handle).await;

    if let Some(add) = add {
        assert!(is_a_lost_node(&add.await));
    }
    drop(home.open_here().expect("the profile file is free"));
    assert!(!lookup.has_ended(), "the lookup still blocks its thread");
    drop(ends);
    until(|| lookup.has_ended()).await;
}

#[tokio::test]
async fn a_close_does_not_wait_for_a_name_lookup_that_the_command_waits_for() {
    within(a_close_leaves_the_lookup_behind(LookupUse::Awaited)).await;
}

#[tokio::test]
async fn a_close_does_not_wait_for_a_name_lookup_that_a_failed_dial_left_behind() {
    within(a_close_leaves_the_lookup_behind(LookupUse::LeftBehind)).await;
}
