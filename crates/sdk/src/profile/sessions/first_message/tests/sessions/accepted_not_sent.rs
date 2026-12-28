// SPDX-License-Identifier: AGPL-3.0-only
//! What a send and an accept answer when no message could be made (ADR 0021 sections 2.6.2, "What
//! a send reports", and 2.7): an account that was accepted stays accepted and the answer says so
//! with the count of deleted texts, a report always names a message that is in the profile, and a
//! copy that is still queued is never told as a message that was not made. Real profiles, sessions
//! and records; the node is the mesh double.

use pigeon_core::outbox::{
    MAX_QUEUED_HEADER_BYTES, MAX_QUEUED_VALUE_BYTES,
    settings::{OutboxSettings, OutboxValues},
};
use pigeon_proto::mailbox_v1::ErrorCode;

use pigeon_store::history::Direction;

use super::{
    accept_gate::asked,
    outbox_resend::{node_address, refusal, texts_of},
    pending_scene::{Kept, parties, start, two_devices},
    request_delete::holds_request_of,
    revoked_support::id_reuse_list,
    seen_messages::request_texts,
    *,
};
use crate::{
    DeliveryState,
    contact_card::ContactCard,
    error::{IntroSendError, TransportError},
    messenger::{AcceptReport, CheckedNames, Delivery, ReplyNotMade},
    profile::{CopyRoute, QueueCopy},
};

async fn accept(run: &mut Kept<'_>) -> Result<AcceptReport, SdkError> {
    run.messenger
        .accept(&mut run.inbox, &run.card, &run.network)
        .await
}

/// Bob is an accepted correspondent, the contact list of the user holds him and his request is
/// over.
fn assert_accepted(run: &Kept<'_>, bob: &Party) {
    assert!(
        run.alice
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
    let mut checked = CheckedNames::default();
    let listed = run.messenger.listed_contacts(&mut checked).unwrap();
    assert_eq!(listed.contacts.len(), 1, "the contact list holds him");
    assert!(!holds_request_of(run.alice, bob), "the request is over");
}

/// The outbox of `alice` has no room for one more copy: the queued copies of another account fill
/// its byte cap.
pub(super) async fn fill_the_outbox(alice: &Party) {
    const COPIES: usize = 16;
    let full = OutboxSettings::new(OutboxValues {
        bytes: (COPIES * MAX_QUEUED_VALUE_BYTES) as u64,
        ..OutboxValues::default()
    })
    .unwrap();
    alice.profile.set_outbox_settings(full);
    let carol = party("carol", 3).await;
    for _ in 0..COPIES {
        let filler = QueueCopy::fresh(CopyRoute::Mailbox {
            network: b"public".to_vec(),
        });
        alice
            .profile
            .queue_copy_for_tests(
                &carol.remote(),
                &filler,
                &vec![7; MAX_QUEUED_VALUE_BYTES - MAX_QUEUED_HEADER_BYTES],
                alice.profile.outbox_now().unwrap(),
            )
            .unwrap();
    }
}

/// `directory` serves the records of `bob` in place of the ones it held.
pub(super) async fn serving_records_of(bob: &Party, directory: MemoryDirectory) -> MemoryDirectory {
    let mut directory = DirectoryClient::new(directory);
    for (kind, record) in [
        (RecordKind::IdentityDoc, &bob.identity_doc),
        (RecordKind::DeviceList, &bob.device_list),
    ] {
        directory
            .publish_record_proto(kind, record.clone(), crate::port::SendPermit::for_test())
            .await
            .unwrap();
    }
    directory.into_node()
}

/// The node serves the records of `bob` and no bundle: each bundle fetch is `NOT_FOUND`.
async fn serve_no_bundle(run: &Kept<'_>, bob: &Party) {
    run.swap_directory(serving_records_of(bob, MemoryDirectory::default()).await);
}

#[tokio::test]
async fn a_bad_bundle_of_the_only_device_leaves_the_account_accepted_and_the_answer_says_why() {
    // The device that wrote gave its id to a new one, and the node serves the bundle of the old.
    let (alice, bob, node, clock) = asked().await;
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
    run.serve(id_reuse_list(&bob, FIRST_VERSION + 1).0).await;

    let accepted = accept(&mut run).await.unwrap();

    assert!(
        matches!(
            accepted.reply(),
            Err(ReplyNotMade::Failed(SdkError::PeerBundle(_)))
        ),
        "{accepted:?}"
    );
    assert_eq!(
        accepted.request_texts_deleted(),
        1,
        "the text came from the device that the list no longer names"
    );
    assert_accepted(&run, &bob);
    assert_eq!(texts_of(&alice, &bob), []);
}

#[tokio::test]
async fn a_first_send_that_accepts_and_finds_a_bad_bundle_says_both_and_counts_the_texts() {
    let (alice, bob, node, clock) = asked().await;
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
    run.serve(id_reuse_list(&bob, FIRST_VERSION + 1).0).await;

    let failed = run.send(b"to bob").await.unwrap_err();

    let SdkError::RequestAcceptedNotSent(told) = failed else {
        panic!("{failed:?}");
    };
    assert!(matches!(told.reason(), SdkError::PeerBundle(_)), "{told:?}");
    assert_eq!(told.request_texts_deleted(), 1);
    assert_accepted(&run, &bob);
    assert_eq!(
        texts_of(&alice, &bob),
        [],
        "the text of the send is nowhere"
    );

    // There is no request to accept any more: the same failure is the plain error of a send.
    let again = run.send(b"to bob").await.unwrap_err();
    assert!(matches!(again, SdkError::PeerBundle(_)), "{again:?}");
}

#[tokio::test]
async fn a_full_outbox_leaves_the_account_accepted_with_its_text_in_the_chat() {
    let (alice, bob, node, clock) = asked().await;
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
    fill_the_outbox(&alice).await;

    let accepted = accept(&mut run).await.unwrap();

    assert!(
        matches!(
            accepted.reply(),
            Err(ReplyNotMade::Failed(SdkError::OutboxFull(_)))
        ),
        "{accepted:?}"
    );
    assert_eq!(accepted.request_texts_deleted(), 0);
    assert_accepted(&run, &bob);
    assert_eq!(
        texts_of(&alice, &bob),
        [("may I?".to_owned(), Direction::Received)]
    );
}

#[tokio::test]
async fn a_first_send_that_accepts_with_a_full_outbox_says_both() {
    let (alice, bob, node, clock) = asked().await;
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
    fill_the_outbox(&alice).await;

    let failed = run.send(b"to bob").await.unwrap_err();

    let SdkError::RequestAcceptedNotSent(told) = failed else {
        panic!("{failed:?}");
    };
    assert!(matches!(told.reason(), SdkError::OutboxFull(_)), "{told:?}");
    assert_eq!(told.request_texts_deleted(), 0);
    assert_accepted(&run, &bob);
    assert_eq!(
        texts_of(&alice, &bob),
        [("may I?".to_owned(), Direction::Received)]
    );
}

#[tokio::test]
async fn a_reply_a_node_refused_for_good_is_told_as_not_made() {
    let (alice, bob, node, clock) = asked().await;
    node.mesh.answer_intros([Err(IntroSendError::PutRefused)]);
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;

    let accepted = accept(&mut run).await.unwrap();

    assert!(
        matches!(accepted.reply(), Err(ReplyNotMade::Unreachable(_))),
        "{accepted:?}"
    );
    assert_accepted(&run, &bob);
}

#[tokio::test]
async fn a_reply_with_a_copy_still_queued_is_never_told_as_not_made() {
    let refused_request = || {
        Err(IntroSendError::Transport(TransportError::Rejected(
            ErrorCode::Invalid,
        )))
    };
    for (what, answers) in [
        (
            "the first node refuses, the second does not answer",
            vec![Err(IntroSendError::PutRefused), Err(refusal().unwrap_err())],
        ),
        (
            "each node refuses the request itself",
            vec![refused_request(), refused_request()],
        ),
    ] {
        let (alice, bob, node, clock) = asked().await;
        node.mesh.answer_intros(answers);
        let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
        // The first node of a card with several holds the mailbox and takes no intro blob.
        run.card = ContactCard::new_crypto(
            &bob.account_id(),
            &[node_address(1), node_address(2), node_address(3)],
        )
        .unwrap();

        let accepted = accept(&mut run).await.unwrap();

        let reply = accepted.reply().unwrap();
        assert!(
            matches!(reply.devices(), [(_, Delivery::Queued)]),
            "{what}: {reply:?}"
        );
        assert_eq!(
            run.state(&reply.copies()[0].id),
            Some(DeliveryState::Queued),
            "{what}"
        );
    }
}

#[tokio::test]
async fn a_reply_no_device_can_get_is_told_as_not_made_whatever_each_device_reports() {
    let clock = start();
    // Both devices are listed; the node serves the bundle of the first for each of them.
    let (mut alice, bob, _second, node, _directory) = two_devices(&clock).await;
    let first = send(&bob, &mut alice, b"may I?").await.unwrap();
    open(&alice, &first).unwrap();
    let mesh = node.mesh.clone();
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
    mesh.answer_intros([Err(IntroSendError::PutRefused)]);

    let accepted = accept(&mut run).await.unwrap();

    let Err(ReplyNotMade::Unreachable(refused)) = accepted.reply() else {
        panic!("{accepted:?}");
    };
    assert_eq!(
        refused.device,
        SdkDeviceId::from_crypto(bob.account.device_id())
    );
    assert_accepted(&run, &bob);
}

#[tokio::test]
async fn a_text_whose_only_device_has_no_bundle_at_the_node_is_kept_and_never_lost() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    serve_no_bundle(&run, &bob).await;

    let sent = run.send(b"to bob").await.unwrap();

    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    let id = sent.copies()[0].id;
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    assert_eq!(
        texts_of(&alice, &bob),
        [("to bob".to_owned(), Direction::Sent)]
    );
    // A later try that finds the same refusal keeps it too, and does not count it as failed.
    run.pass(std::time::Duration::from_hours(1));
    let report = run.resend().await.unwrap();
    assert_eq!(
        (report.still_queued(), report.failed()),
        (1, 0),
        "{report:?}"
    );
    assert_eq!(run.state(&id), Some(DeliveryState::Pending));
    let at_once = run.resend().await.unwrap();
    assert_eq!(
        at_once.still_queued(),
        0,
        "the address waits, no text is tried"
    );
}

#[tokio::test]
async fn a_second_text_never_overtakes_a_first_one_whose_bundle_the_node_does_not_hold() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    let served = std::mem::take(&mut *run.directory.lock().unwrap());
    serve_no_bundle(&run, &bob).await;

    let mut ids = Vec::new();
    for text in [b"first".as_slice(), b"second"] {
        let sent = run.send(text).await.unwrap();
        assert!(
            matches!(sent.devices(), [(_, Delivery::Queued)]),
            "{sent:?}"
        );
        ids.push(sent.copies()[0].id);
    }

    for id in &ids {
        assert_eq!(run.state(id), Some(DeliveryState::Pending));
    }
    assert_eq!(run.mesh.intro_attempts(), 0, "nothing was sealed or sent");
    // The node holds the bundle now: both go, the first before the second.
    run.swap_directory(served);
    run.pass(std::time::Duration::from_hours(1));
    let report = run.resend().await.unwrap();
    assert_eq!((report.sent(), report.still_queued()), (2, 0), "{report:?}");
    for intro in run.mesh.stored_intros() {
        open(&bob, &intro.blob).unwrap();
    }
    assert_eq!(
        request_texts(&bob, &alice),
        [b"first".to_vec(), b"second".to_vec()]
    );
}

#[tokio::test]
async fn a_reply_whose_only_device_has_no_bundle_at_the_node_is_told_as_not_made() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    serve_no_bundle(&run, &bob).await;

    let accepted = accept(&mut run).await.unwrap();

    assert!(
        matches!(
            accepted.reply(),
            Err(ReplyNotMade::Failed(SdkError::Transport(
                TransportError::DirectoryRefused { .. }
            )))
        ),
        "{accepted:?}"
    );
}
