// SPDX-License-Identifier: AGPL-3.0-only
//! A text that reaches a device which fetched no device list since its profile was opened (ADR
//! 0002 section 2.10, R7; ADR 0021 section 2.6.2), against the real `pigeon-node` binary. When the
//! node serves the list of the sender, the first text is stored and acknowledged once. When it
//! withholds the list, the text waits at the node, is handed out with no sender once the hold
//! ends, and the sender never reads that it was acknowledged: after the second seal the message
//! ends as failed.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{
    DeliveryState, FailedReason, InboxOutcome, NodeRoles,
    error::SdkError,
    messenger::{MIN_RECEIVE_POLL_INTERVAL, MessageId},
};

use super::{
    WAIT,
    delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY},
    reseal::{Device, PAST_THE_WAIT, Party, granted},
    seen_message::shown_until_quiet,
};
use crate::support::{
    node_process::NodeProcess, recording_connector::Recording, username::roles_of,
};

/// The time a message is held for the list of its sender, at the default settings.
const HOLD: Duration = Duration::from_mins(10);
/// How long a read waits for a message that the node must not hand out.
const SHORT_WAIT: Duration = Duration::from_secs(2);

/// Alice and Bob exchanged their grants and Alice's first message is acknowledged; then Bob closes
/// his application and opens it again.
async fn bob_reopened(alice: &Party, bob: Party, roles: &NodeRoles) -> Party {
    let mut alice_device = Device::on_the_system_clock(alice, Recording::new(), roles).await;
    let bobs_clock = Arc::new(AheadClock::default());
    let mut bob_device = bob_on(&bob, Recording::new(), roles, &bobs_clock).await;
    granted(&mut alice_device, &mut bob_device).await;
    bob_device.next_control().await;
    alice_device.next_control().await;
    bobs_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let sent = bob_device.resend(alice, &alice_device.card).await.sent();
    for _ in 0..sent {
        alice_device.next_control().await;
    }
    drop(bob_device);
    bob.reopened()
}

async fn bob_on<'a>(
    bob: &'a Party,
    connector: Recording,
    roles: &NodeRoles,
    clock: &Arc<AheadClock>,
) -> Device<'a> {
    Device::start(bob, connector, roles, Arc::clone(clock) as Arc<dyn Clock>).await
}

/// Sends `text` and returns its id.
async fn sent(from: &mut Device<'_>, to: &Device<'_>, text: &[u8]) -> MessageId {
    let report = from.send(&to.card, text).await;
    assert!(report.taken_for_every_device(), "{report:?}");
    report.copies()[0].id
}

/// The next text of `device`, which must come with no sender.
async fn next_unnamed(device: &mut Device<'_>) -> Vec<u8> {
    loop {
        match device
            .inbox
            .receive(WAIT, MIN_RECEIVE_POLL_INTERVAL)
            .await
            .unwrap()
        {
            InboxOutcome::Control => {}
            InboxOutcome::UnconfirmedMessage(text) => return text.to_vec(),
            InboxOutcome::Message(..)
            | InboxOutcome::MessageRequest { .. }
            | InboxOutcome::Linking(_) => panic!("a message with no sender was expected"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_text_after_an_open_is_stored_and_acknowledged_once() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let bob = bob_reopened(&alice, bob, &roles).await;
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let bobs_clock = Arc::new(AheadClock::default());
    let mut bob_device = bob_on(&bob, Recording::new(), &roles, &bobs_clock).await;
    let id = sent(&mut alice_device, &bob_device, b"after the open").await;

    assert_eq!(bob_device.next_message().await, b"after the open");

    bobs_clock.move_ahead(2 * PAST_THE_FIRST_DELAY);
    let acknowledged = bob_device.resend(&alice, &alice_device.card).await;
    assert_eq!(acknowledged.sent(), 1, "{acknowledged:?}");
    alice_device.next_control().await;
    assert_eq!(alice_device.state(&id), DeliveryState::Acknowledged);
    bobs_clock.move_ahead(4 * PAST_THE_FIRST_DELAY);
    let again = bob_device.resend(&alice, &alice_device.card).await;
    assert_eq!(again.sent(), 0, "acknowledged once: {again:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_whose_list_is_withheld_is_never_acknowledged_and_ends_as_failed() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let bob = bob_reopened(&alice, bob, &roles).await;
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;
    let bobs_clock = Arc::new(AheadClock::default());
    let withholding = Recording::new();
    let mut bob_device = bob_on(&bob, withholding.clone(), &roles, &bobs_clock).await;
    withholding.fail_device_lists(true);
    let id = sent(&mut alice_device, &bob_device, b"unconfirmed").await;

    let waiting = bob_device
        .inbox
        .receive(SHORT_WAIT, MIN_RECEIVE_POLL_INTERVAL)
        .await;
    assert!(
        matches!(waiting, Err(SdkError::Transport(_))),
        "the text waits at the node, and the read says why"
    );
    bob.clock.advance(HOLD);
    assert_eq!(next_unnamed(&mut bob_device).await, b"unconfirmed");

    bobs_clock.move_ahead(2 * PAST_THE_FIRST_DELAY);
    let owed = bob_device.resend(&alice, &alice_device.card).await;
    assert_eq!(owed.sent(), 0, "no acknowledgement: {owed:?}");
    assert_eq!(alice_device.state(&id), DeliveryState::Sent);

    // A copy is sealed again, and ends, only after the own inbox was read to empty.
    let shown = shown_until_quiet(&mut alice_device).await;
    assert_eq!(shown.len(), 0, "Bob wrote her nothing");
    alice.clock.advance(PAST_THE_WAIT);
    let resealed = alice_device.resend(&bob, &bob_device.card).await;
    assert_eq!(resealed.sent(), 1, "{resealed:?}");
    assert_eq!(next_unnamed(&mut bob_device).await, b"unconfirmed");
    assert_eq!(alice_device.state(&id), DeliveryState::Sent);
    alice.clock.advance(PAST_THE_WAIT);
    let ended = alice_device.resend(&bob, &bob_device.card).await;

    assert_eq!(ended.failed(), 1, "{ended:?}");
    assert_eq!(
        alice_device.state(&id),
        DeliveryState::Failed(FailedReason::Unacknowledged)
    );
}
