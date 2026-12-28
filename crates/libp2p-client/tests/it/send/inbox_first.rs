// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox comes first (ADR 0021 section 2.6.2), against the real `pigeon-node` binary: a sender
//! that was closed past the age limit of its texts finds the acknowledgements in its mailbox, so
//! no resend before that read may say that the texts were not delivered.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::clock::Clock;
use pigeon_sdk::DeliveryState;

use super::{
    delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY},
    reseal::{Device, Party, granted},
    seen_message::shown_until_quiet,
};
use crate::support::{
    node_process::NodeProcess, recording_connector::Recording, username::roles_of,
};

/// Past the age limit of a text (7 days, the default of the outbox settings).
const PAST_THE_AGE_LIMIT: Duration = Duration::from_hours(8 * 24);

#[tokio::test(flavor = "multi_thread")]
async fn a_sender_closed_past_the_age_limit_reads_its_acknowledgement_and_the_message_is_acknowledged()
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
    // Bob reads the grant of Alice and answers it once; Alice reads that answer.
    bob_device.next_control().await;
    alice_device.next_control().await;
    let second = alice_device.send(&bob_device.card, b"second").await;
    let id = second.copies()[0].id;
    assert_eq!(bob_device.next_message().await, b"second");

    // Alice closes the application; the acknowledgements reach her mailbox after that.
    let alices_card = alice_device.card.clone();
    drop(alice_device);
    let alice = alice.reopened();
    bobs_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let acknowledged = bob_device.resend(&alice, &alices_card).await;
    assert_eq!(acknowledged.sent(), 2, "the request and the text");
    alice.clock.advance(PAST_THE_AGE_LIMIT);
    let mut alice_device = Device::on_the_system_clock(&alice, Recording::new(), &roles).await;

    let before = alice_device.resend(&bob, &bob_device.card).await;

    assert_eq!(before.waiting_for_inbox(), 2, "{before:?}");
    assert_eq!((before.sent(), before.failed()), (0, 0));
    assert_eq!(alice_device.state(&id), DeliveryState::Sent);
    alice_device.next_control().await;
    alice_device.next_control().await;
    assert_eq!(alice_device.state(&id), DeliveryState::Acknowledged);
    let after = alice_device.resend(&bob, &bob_device.card).await;
    assert!(after.nothing_left(), "{after:?}");
    assert_eq!(alice_device.state(&id), DeliveryState::Acknowledged);
    assert_eq!(
        shown_until_quiet(&mut bob_device).await,
        Vec::<Vec<u8>>::new(),
        "Bob holds the one text he read"
    );
}
