// SPDX-License-Identifier: AGPL-3.0-only
//! A text that no node could take is kept only for an accepted correspondent (ADR 0021 section
//! 2.6.2, "Pending"): for an open message request, and for an account the user only looked up, the
//! send is the error of the wire and writes nothing, so no text of the user waits for an account
//! that the accept rules never saw. Real profiles, sessions and records; the node is the mesh
//! double.

use pigeon_core::outbound::OutboundConversation;
use pigeon_crypto::device_bundle::VerifiedDeviceBundle;

use super::{
    outbox_resend::texts_of,
    pending_scene::{Kept, parties, start},
    request_delete::holds_request_of,
    *,
};
use crate::messenger::Delivery;

/// More strangers than a profile keeps requests of.
const STRANGERS: usize = 64;

/// The request of `from` is open at `owner`: its first message was opened and nobody accepted it.
async fn asks(from: &Party, owner: &mut Party) {
    let first = send(from, owner, b"may I?").await.unwrap();
    assert_eq!(open(owner, &first).unwrap().as_slice(), b"may I?");
    assert!(holds_request_of(owner, from));
}

/// The first messages of [`STRANGERS`] accounts to `owner`, one of each.
async fn first_messages_of_strangers(owner: &mut Party) -> Vec<Vec<u8>> {
    let device = owner.remote();
    let account = *owner.account_id().as_bytes();
    let mut messages = Vec::with_capacity(STRANGERS);
    for number in 0..STRANGERS {
        let stranger = sender(&format!("stranger{number}"));
        let fetched = owner
            .served
            .fetch_bundle(account, device.device_id().get())
            .await
            .unwrap();
        let bundle =
            VerifiedDeviceBundle::verify(&fetched.bundle, owner.account.keys().unwrap(), &device)
                .unwrap();
        let mut conversation = OutboundConversation::start_to_device(
            &stranger.device.account,
            &device,
            &bundle,
            fetched.one_time_prekey.as_ref(),
            clock(),
        )
        .unwrap();
        messages.push(stranger.seal(&mut conversation, b"may I?"));
    }
    messages
}

/// The send of `run` was refused by the wire, and the profile kept nothing of its text.
async fn assert_refused_and_nothing_kept(run: &mut Kept<'_>, bob: &Party) {
    run.down();
    let before = every_row_of(run.alice);

    let refused = run.send(b"to bob").await;

    assert!(
        matches!(refused, Err(SdkError::Transport(_))),
        "{refused:?}"
    );
    assert_eq!(every_row_of(run.alice), before, "nothing was written");
    assert_eq!(run.pending_names(), Vec::<String>::new());
    assert_eq!(texts_of(run.alice, bob), [], "no history row");
}

/// The drain finds nothing to send once a node answers again.
async fn assert_nothing_goes_later(run: &mut Kept<'_>) {
    run.up();
    let intros = run.mesh.intro_attempts();
    let later = run.resend().await.unwrap();
    assert_eq!((later.sent(), later.still_queued()), (0, 0));
    assert_eq!(run.mesh.intro_attempts(), intros);
}

#[tokio::test]
async fn a_text_for_an_open_request_is_not_kept_while_no_node_answers() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    asks(&bob, &mut alice).await;
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;

    assert_refused_and_nothing_kept(&mut run, &bob).await;

    assert_nothing_goes_later(&mut run).await;
    assert!(holds_request_of(&alice, &bob), "the request still waits");
}

#[tokio::test]
async fn a_text_for_an_account_that_was_only_looked_up_is_not_kept_while_no_node_answers() {
    let clock = start();
    let (alice, bob, node) = parties(&clock).await;
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;

    assert_refused_and_nothing_kept(&mut run, &bob).await;

    assert_nothing_goes_later(&mut run).await;
    assert!(
        !alice
            .profile
            .is_correspondent_crypto(&bob.account_id())
            .unwrap()
    );
}

/// The control of the two above: once the account is accepted, the same text is kept and goes.
#[tokio::test]
async fn a_text_for_a_request_that_was_accepted_is_kept_and_goes_once_a_node_answers() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    asks(&bob, &mut alice).await;
    let mut run = Kept::stored(&alice, &bob, node, clock).await;
    run.down();

    let sent = run.send(b"to bob").await.unwrap();

    assert!(
        matches!(sent.devices(), [(_, Delivery::Queued)]),
        "{sent:?}"
    );
    run.up();
    assert_eq!(run.resend().await.unwrap().sent(), 1);
}

#[tokio::test]
async fn a_flood_of_new_strangers_that_pushes_a_request_out_takes_no_text_of_the_user() {
    let clock = start();
    let (mut alice, bob, node) = parties(&clock).await;
    asks(&bob, &mut alice).await;
    let strangers = first_messages_of_strangers(&mut alice).await;
    let mut run = Kept::looked_up(&alice, &bob, node, clock).await;
    run.down();

    let answered = run.send(b"to bob").await;
    // The strangers write later, so the request of Bob is the oldest one.
    run.pass(Duration::from_secs(1));
    for message in &strangers {
        open(&alice, message).unwrap();
    }

    assert!(!holds_request_of(&alice, &bob), "the flood pushed it out");
    assert!(
        matches!(answered, Err(SdkError::Transport(_))),
        "the user was told that the text did not go: {answered:?}"
    );
    assert_eq!(run.pending_names(), Vec::<String>::new());
    assert_eq!(texts_of(&alice, &bob), []);
}
