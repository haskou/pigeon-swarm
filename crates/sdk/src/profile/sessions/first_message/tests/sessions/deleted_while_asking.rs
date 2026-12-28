// SPDX-License-Identifier: AGPL-3.0-only
//! A contact that the program deletes while a call of its own waits for the records of that
//! contact: a send, a resend and a confirmation of senders end with an error and write nothing
//! back, whichever answer they waited for. An account that was never held is added, as before.
//! Real profiles, sessions and records; the node is the directory double, and the delete runs
//! before it answers.

use pigeon_proto::directory::{DirectoryRequest, RecordKind};

use super::{
    confirmation::send_through,
    history::{SharedDirectory, node_of, set_before_answer},
    outbox_resend::texts_of,
    pending_scene::{Kept, parties, start},
    send_conflict::OtherHandle,
    *,
};

/// The answer a call waits for while the contact is deleted.
#[derive(Clone, Copy)]
enum Awaited {
    Document,
    List,
    Bundle,
}

impl Awaited {
    const fn is_asked_by(self, request: &DirectoryRequest) -> bool {
        match self {
            Self::Document => matches!(
                request,
                DirectoryRequest::FetchRecord {
                    kind: RecordKind::IdentityDoc,
                    ..
                }
            ),
            Self::List => matches!(
                request,
                DirectoryRequest::FetchRecord {
                    kind: RecordKind::DeviceList,
                    ..
                }
            ),
            Self::Bundle => matches!(request, DirectoryRequest::FetchBundle { .. }),
        }
    }
}

/// A hook that deletes the contact `bob` of `alice` once, before `awaited` is answered.
fn delete_before(
    awaited: Awaited,
    alice: &Party,
    bob: &Party,
) -> impl FnMut(&DirectoryRequest) + use<> {
    let account = bob.account_id();
    let mut other = Some(OtherHandle::of(alice, bob).profile);
    move |request| {
        if awaited.is_asked_by(request)
            && let Some(profile) = other.take()
        {
            profile.delete_contact(&account).unwrap();
        }
    }
}

/// Nothing of the deleted contact `bob` came back to `alice`: no contact, no accepted account, no
/// text in the chat and no copy or kept text to send.
fn assert_stays_deleted(alice: &Party, bob: &Party) {
    let account = bob.account_id();
    let tombstone = alice.profile.tombstone_for_a_test(&account).unwrap();
    assert!(tombstone.is_some(), "the contact was deleted");
    assert!(alice.profile.contact_crypto(&account).unwrap().is_none());
    assert!(!alice.profile.is_correspondent_crypto(&account).unwrap());
    assert_eq!(texts_of(alice, bob), []);
    for family in ["outbox.p.v1.", "outbox.q.v1."] {
        let rows = alice.profile.database.names_with_prefix(family).unwrap();
        assert_eq!(rows, Vec::<String>::new());
    }
}

/// Alice sends to her contact Bob and deletes him before `awaited` is answered.
async fn assert_a_send_ends_with_a_contact_deleted_before(awaited: Awaited) {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let hook = set_before_answer(delete_before(awaited, &alice, &bob));

    let sent = run.send(b"to bob").await;
    drop(hook);

    assert_eq!(sent.err(), Some(SdkError::ProfileNotAContact));
    assert_stays_deleted(&alice, &bob);
    assert_eq!(run.mesh.intro_attempts(), 0, "nothing was sent");
}

#[tokio::test]
async fn a_contact_deleted_while_a_send_asks_for_its_document_is_not_written_back() {
    assert_a_send_ends_with_a_contact_deleted_before(Awaited::Document).await;
}

#[tokio::test]
async fn a_contact_deleted_while_a_send_asks_for_its_list_is_not_written_back() {
    assert_a_send_ends_with_a_contact_deleted_before(Awaited::List).await;
}

#[tokio::test]
async fn a_contact_deleted_while_a_send_asks_for_a_bundle_is_not_written_back() {
    assert_a_send_ends_with_a_contact_deleted_before(Awaited::Bundle).await;
}

#[tokio::test]
async fn a_contact_deleted_while_a_resend_asks_for_its_list_is_not_written_back() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();
    run.send(b"to bob").await.unwrap();
    assert_eq!(run.pending_names().len(), 1, "the text is kept");
    run.up();
    run.pass(Duration::from_hours(1));
    let hook = set_before_answer(delete_before(Awaited::List, &alice, &bob));

    let resent = run.resend().await;
    drop(hook);

    assert_eq!(resent.err(), Some(SdkError::ProfileNotAContact));
    assert_stays_deleted(&alice, &bob);
    assert_eq!(run.mesh.intro_attempts(), 0, "nothing was sent");
}

#[tokio::test]
async fn a_contact_deleted_while_the_first_seal_after_an_open_asks_for_its_list_is_not_written_back()
 {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"one").await.unwrap();
    // A new open holds the session and has fetched no list yet.
    alice.restart();
    let mut directory = DirectoryClient::new(SharedDirectory::of(node_of(&mut bob).directory));
    let hook = set_before_answer(delete_before(Awaited::List, &alice, &bob));

    let sealed = send_through(&alice, &mut directory, &bob, b"two").await;
    drop(hook);

    assert_eq!(sealed.err(), Some(SdkError::ProfileNotAContact));
    assert_stays_deleted(&alice, &bob);
}

#[tokio::test]
async fn a_contact_deleted_while_its_senders_are_confirmed_is_not_written_back() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let run = Kept::stored(&alice, &bob, node, clock).await;
    let hook = set_before_answer(delete_before(Awaited::List, &alice, &bob));

    let confirmed = run
        .messenger
        .confirm_senders(&crate::NetworkId::public(), &run.card)
        .await;
    drop(hook);

    assert_eq!(confirmed.err(), Some(SdkError::ProfileNotAContact));
    assert_stays_deleted(&alice, &bob);
}

#[tokio::test]
async fn an_account_that_was_never_held_is_added_by_a_send_and_by_a_confirmation_of_senders() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stranger(&alice, &bob, node, clock).await;
    let holds_bob = || {
        alice
            .profile
            .contact_crypto(&bob.account_id())
            .unwrap()
            .is_some()
    };
    assert!(!holds_bob());

    run.messenger
        .confirm_senders(&crate::NetworkId::public(), &run.card)
        .await
        .unwrap();
    assert!(holds_bob(), "added by the confirmation");
    alice.profile.delete_contact(&bob.account_id()).unwrap();
    assert!(!holds_bob());
    run.send(b"to bob").await.unwrap();

    assert!(holds_bob(), "added by the send");
    assert_eq!(texts_of(&alice, &bob).len(), 1);
}
