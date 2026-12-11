// SPDX-License-Identifier: AGPL-3.0-only
//! A text is shown once, by its message id, whichever copy of it arrives first (ADR 0021 section
//! 2.6.2, "Seen message ids (receiver)", and "Late replicas"), against the real `pigeon-node`
//! binary. The sender's profile reads a wall clock the test moves, so the 72-hour wait before a
//! new seal passes without sleeping; the receiver's messenger reads the system clock or a clock a
//! few seconds ahead of it.
//!
//! The original copy that arrives after its new seal is read once and confirmed; the new seal of
//! a message request that was read and not accepted is not shown again; and the new seal of a text
//! of an accepted correspondent is acknowledged, so the copy ends as acknowledged and never as
//! unacknowledged.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    DeliveryState, InboxOutcome, ResendReport, error::SdkError,
    messenger::MIN_RECEIVE_POLL_INTERVAL,
};

use super::{
    delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY},
    reseal::{Device, PAST_THE_WAIT, Party, blobs_for, granted},
};
use crate::support::{
    node_process::NodeProcess, recording_connector::Recording, username::roles_of,
};

/// How long a read waits for a text that must not come.
const QUIET: Duration = Duration::from_secs(3);

/// Reads `device` until nothing more arrives, and returns the texts shown on the way.
pub(super) async fn shown_until_quiet(device: &mut Device<'_>) -> Vec<Vec<u8>> {
    let mut texts = Vec::new();
    loop {
        match device.inbox.receive(QUIET, MIN_RECEIVE_POLL_INTERVAL).await {
            Ok(InboxOutcome::Message(text, _) | InboxOutcome::UnconfirmedMessage(text)) => {
                texts.push(text.to_vec());
            }
            Ok(InboxOutcome::Control) => {}
            Ok(InboxOutcome::Linking(_)) => panic!("the linking took a blob of a messaging step"),
            Err(SdkError::NothingReceived) => return texts,
            Err(error) => panic!("the read failed: {error:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_original_that_arrives_after_its_new_seal_is_not_shown_again_and_is_confirmed() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let mut bob_device = Device::on_the_system_clock(&bob, Recording::new(), &roles).await;
    granted(&mut alice_device, &mut bob_device).await;
    let second = alice_device.send(&bob_device.card, b"second").await;
    let id = second.copies()[0].id;
    // Bob does not read: the node holds the original when the new seal is put beside it.
    let before = blobs_for(&bob, &address).await;
    alice.clock.advance(PAST_THE_WAIT);
    let resealed = alice_device.resend(&bob, &bob_device.card).await;
    assert_eq!(resealed.sent(), 2, "{resealed:?}");
    assert_eq!(
        blobs_for(&bob, &address).await,
        before + 2,
        "the original, the new seal of it and the new seal of the request"
    );

    let shown = shown_until_quiet(&mut bob_device).await;

    assert_eq!(
        shown,
        [b"second".to_vec()],
        "two ciphertexts of one id, one text shown"
    );
    assert_eq!(
        blobs_for(&bob, &address).await,
        0,
        "the duplicates were confirmed and deleted at the node"
    );
    assert_eq!(alice_device.state(&id), DeliveryState::Sent);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_new_seal_of_a_message_request_that_was_read_and_not_accepted_is_not_shown_again() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let mut bob_device = Device::on_the_system_clock(&bob, Recording::new(), &roles).await;
    let first = alice_device.send(&bob_device.card, b"hello").await;
    let id = first.copies()[0].id;
    assert_eq!(bob_device.next_message().await, b"hello");

    alice.clock.advance(PAST_THE_WAIT);
    let report = alice_device.resend(&bob, &bob_device.card).await;

    assert_eq!(report.sent(), 1, "{report:?}");
    assert!(
        shown_until_quiet(&mut bob_device).await.is_empty(),
        "the request was shown once"
    );
    assert_eq!(
        alice_device.state(&id),
        DeliveryState::Sent,
        "a message request is not acknowledged before it is accepted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_new_seal_of_a_text_of_an_accepted_correspondent_is_acknowledged_and_the_copy_ends_acknowledged()
 {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let bobs_clock = Arc::new(AheadClock::default());
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let mut bob_device = Device::start(
        &bob,
        Recording::new(),
        &roles,
        Arc::clone(&bobs_clock) as Arc<dyn Clock>,
    )
    .await;
    granted(&mut alice_device, &mut bob_device).await;
    let second = alice_device.send(&bob_device.card, b"second").await;
    let id = second.copies()[0].id;
    assert_eq!(bob_device.next_message().await, b"second");
    // No acknowledgement reaches Alice: Bob's is held back by the first delay. After the wait
    // she seals the text again, and Bob does not show it a second time.
    alice.clock.advance(PAST_THE_WAIT);
    assert_eq!(alice_device.resend(&bob, &bob_device.card).await.sent(), 2);
    assert_eq!(
        shown_until_quiet(&mut bob_device).await,
        Vec::<Vec<u8>>::new()
    );

    bobs_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let due = bob_device.resend(&alice, &alice_device.card).await;
    assert!(due.sent() >= 1, "{due:?}");
    for _ in 0..due.sent() {
        alice_device.next_control().await;
    }

    assert_eq!(alice_device.state(&id), DeliveryState::Acknowledged);
    alice.clock.advance(PAST_THE_WAIT);
    assert_eq!(
        alice_device.resend(&bob, &bob_device.card).await,
        ResendReport::default(),
        "an acknowledged copy is sealed no more"
    );
}
