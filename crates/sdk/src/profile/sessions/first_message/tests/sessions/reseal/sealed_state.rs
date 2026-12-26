// SPDX-License-Identifier: AGPL-3.0-only
//! The session state that a text copy names (ADR 0021 section 2.6.2, "Rows"): the base key of the
//! state its own blob was sealed on, stored in the commit of the seal and kept when a node takes
//! the copy. Bob starts a state of his own between two seals, so the state of the first seal and
//! the current one differ.

use pigeon_core::{outbox::inbox_read::OwnMailboxes, payload::SizeClass};
use pigeon_crypto::{log_forms::Watched as LogWatched, session::seen_base_key::BASE_KEY_BYTES};
use pigeon_store::outbox::AwaitingRecord;

use super::super::{
    outbox_paths::DENIED,
    pending_scene::Kept,
    refused_ticket::{Chat, LONGEST_WAIT, no_ticket, one_node},
};
use super::*;
use crate::profile::{
    devices::grants::send::{PeerDevice, SendContent},
    tests::log_capture::Capture,
};

pub(super) type BaseKey = [u8; BASE_KEY_BYTES];

/// The base key of the state that Alice's session with Bob's device has now.
pub(super) fn current_state(alice: &Party, bob: &Party) -> BaseKey {
    conversation_with(alice, bob).current_base_key().unwrap()
}

/// The one copy of Alice for Bob's device that a node took.
fn awaiting(alice: &Party, bob: &Party) -> AwaitingRecord {
    let address = SessionRecordAddress::of(&bob.remote()).unwrap();
    let mut copies = alice.profile.due_copies(&address, u64::MAX).unwrap();
    assert_eq!(copies.len(), 1);
    copies.remove(0)
}

/// A message of Bob's device on a state it starts itself, for he read nothing of Alice. It
/// acknowledges a copy that Alice never made, so it changes nothing but the session.
pub(super) async fn start_of_bob(
    alice: &Party,
    bob: &Party,
    records: &mut DirectoryClient<MemoryDirectory>,
) -> Vec<u8> {
    bob.holds_the_contact(alice);
    bob.profile
        .seal_content_for_device(
            &bob.profile.device_account().unwrap(),
            records,
            PeerDevice {
                peer: &alice.account_id(),
                device_id: alice.account.device_id(),
            },
            &SendContent::ack(
                CoreMessageId::from_bytes([0xA5; 16]),
                &bob.profile.use_for_tests(b"public"),
                SizeClass::MailboxPut,
            ),
            clock(),
            None,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn a_text_names_the_state_of_its_seal_after_a_send_and_the_new_one_after_a_resend() {
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let first = current_state(&alice, &bob);
    assert_eq!(awaiting(&alice, &bob).state().as_bytes(), &first);
    run.post
        .hold(vec![start_of_bob(&alice, &bob, &mut records).await]);

    run.read_to_empty().await;

    let second = current_state(&alice, &bob);
    assert_ne!(first, second, "Bob started another state");
    assert_eq!(
        awaiting(&alice, &bob).state().as_bytes(),
        &first,
        "the copy still names the state it was sealed on"
    );
    run.pass(WAIT);
    assert_eq!(counts(&run.resend().await), (1, 0, 0, 0));
    let again = awaiting(&alice, &bob);
    assert_eq!(again.round(), Round::Reseal);
    assert_eq!(again.state().as_bytes(), &current_state(&alice, &bob));
    assert_eq!(again.state().as_bytes(), &second);
}

#[tokio::test]
async fn a_kept_text_names_the_state_of_the_seal_that_its_keys_let_it_have() {
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Kept::stored(&alice, &bob, node, time.clone()).await;
    run.down();
    run.send(b"to bob").await.unwrap();
    assert_eq!(run.pending_names().len(), 1);
    run.up();
    run.pass(Duration::from_hours(1));

    let report = run.resend().await.unwrap();

    assert_eq!((report.sent(), run.pending_names().len()), (1, 0));
    assert_eq!(
        awaiting(&alice, &bob).state().as_bytes(),
        &current_state(&alice, &bob)
    );
}

#[tokio::test]
async fn a_text_that_a_refused_put_moves_to_the_intro_queue_names_its_new_seal_and_keeps_its_turn()
{
    let time = start();
    let (mut alice, bob, node) = parties(&time).await;
    let mut records = records_of(&mut alice);
    let mut chat = Chat::open(&alice, &bob, node, card_at(&bob, 1), &one_node(), &time).await;
    assert_eq!(chat.say("text 1").await.0, Delivery::Intro);
    keep_grant_of(&alice, &bob);
    chat.mesh
        .answer_puts([Err(TransportError::TimedOut), Err(TransportError::TimedOut)]);
    let (delivery, moved) = chat.say("text 2").await;
    assert_eq!(delivery, Delivery::Queued);
    let (delivery, _) = chat.say("text 3").await;
    assert_eq!(delivery, Delivery::Queued);
    let head = || {
        alice
            .profile
            .queue_head(
                &SessionRecordAddress::of(&bob.remote()).unwrap(),
                &OwnMailboxes::unread(b"public"),
            )
            .unwrap()
            .unwrap()
    };
    let first = current_state(&alice, &bob);
    assert_eq!(head().id(), &moved.to_core());
    assert_eq!(head().state().unwrap().as_bytes(), &first);
    chat.post
        .hold(vec![start_of_bob(&alice, &bob, &mut records).await]);
    while chat.inbox.poll().await.unwrap().is_some() {}
    let second = current_state(&alice, &bob);
    assert_ne!(first, second, "Bob started another state");
    chat.clock.advance(LONGEST_WAIT);
    chat.mesh.answer_puts([Err(DENIED)]);
    chat.mesh
        .answer_intros([no_ticket(), no_ticket(), no_ticket()]);

    chat.resend().await;

    let next = head();
    assert!(matches!(next.route(), Route::Intro { .. }));
    assert_eq!(next.id(), &moved.to_core(), "it keeps its turn");
    assert_eq!(next.state().unwrap().as_bytes(), &second);
}

#[tokio::test]
async fn no_log_line_and_no_report_of_a_resend_names_the_state_of_a_copy() {
    let capture = Capture::install();
    let time = start();
    let (alice, bob, node) = parties(&time).await;
    let mut run = Scene::taken(&alice, &bob, node, time.clone()).await;
    let state = current_state(&alice, &bob);
    run.pass(WAIT);
    run.mesh.answer_intros([refusal(), refusal()]);

    let refused = run.resend().await;
    run.pass(LONGEST_WAIT);
    let sent = run.resend().await;

    assert_eq!((refused.sent(), refused.still_queued()), (0, 1));
    assert_eq!(sent.sent(), 1, "{sent:?}");
    let copy = awaiting(&alice, &bob);
    let fresh = current_state(&alice, &bob);
    assert_ne!(
        fresh, state,
        "nothing answered on the state of the first seal"
    );
    assert_eq!(copy.state().as_bytes(), &fresh);
    let watched = [
        LogWatched::bytes("state", &state),
        LogWatched::bytes("fresh", &fresh),
    ];
    capture.assert_prints_none_of(&watched);
    for shown in [
        format!("{refused:?}"),
        format!("{sent:?}"),
        format!("{copy:?}"),
    ] {
        pigeon_crypto::log_forms::assert_no_leaks(&shown, &watched);
    }

    // The control: the capture sees a line that does print the state.
    tracing::warn!(?state, "control line");
    assert!(
        !capture.leaks(&watched).is_empty(),
        "the capture reads what the product logs"
    );
}
