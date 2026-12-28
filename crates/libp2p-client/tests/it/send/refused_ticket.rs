// SPDX-License-Identifier: AGPL-3.0-only
//! First messages that find no ticket at the intro node (ADR 0021 section 2.6.2, rules 9 and 10),
//! against the real `pigeon-node` binary at its default intro limits: the node gives five tickets
//! at once for one device, so the texts typed after the fifth wait, and once the contact granted a
//! mailbox they go there with the bytes they were sealed with.

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_sdk::{DeliveryState, messenger::Delivery};

use super::{
    delivery_ack::AheadClock,
    reseal::{Device, Party},
    seen_message::shown_until_quiet,
};
use crate::support::{
    node_process::NodeProcess, recording_connector::Recording, username::roles_of,
};

/// Past the wait after two failed tries in a row (30 s, then 60 s, of which jitter only takes),
/// and inside the time window in which the node accepts a `Put`.
pub(super) const PAST_THE_SECOND_WAIT: u64 = 61;

/// The tickets the node gives at once to one sender for one device (its default).
const TICKETS_AT_ONCE: usize = 5;

#[tokio::test(flavor = "multi_thread")]
async fn eight_first_texts_all_arrive_in_order_once_the_contact_answers() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let alices_clock = Arc::new(AheadClock::default());
    let connector = Recording::new();
    let mut alice_device = Device::start(
        &alice,
        connector.clone(),
        &roles,
        Arc::clone(&alices_clock) as Arc<dyn Clock>,
    )
    .await;
    let mut bob_device = Device::on_the_system_clock(&bob, Recording::new(), &roles).await;
    let texts: Vec<Vec<u8>> = (1..=8).map(|n| format!("text {n}").into_bytes()).collect();

    let mut ids = Vec::new();
    for (index, text) in texts.iter().enumerate() {
        let report = alice_device.send(&bob_device.card, text).await;
        let expected = if index < TICKETS_AT_ONCE {
            Delivery::Intro
        } else {
            Delivery::Queued
        };
        assert_eq!(report.devices(), &[(bob.device, expected)], "text {index}");
        ids.push(report.copies()[0].id);
    }
    for (index, id) in ids.iter().enumerate() {
        let expected = if index < TICKETS_AT_ONCE {
            DeliveryState::Sent
        } else {
            DeliveryState::Queued
        };
        assert_eq!(alice_device.state(id), expected, "text {index}");
    }

    // Bob reads what the node took and answers: Alice holds the grant of his mailbox.
    for text in &texts[..TICKETS_AT_ONCE] {
        assert_eq!(&bob_device.next_message().await, text);
    }
    let answered = bob_device.accept(&alice_device.card).await;
    assert!(answered.taken_for_every_device());
    alice_device.next_control().await;
    connector.clear();
    alices_clock.move_ahead(PAST_THE_SECOND_WAIT);
    let report = alice_device.resend(&bob, &bob_device.card).await;

    assert_eq!((report.sent(), report.failed()), (3, 0), "{report:?}");
    assert_eq!(connector.addresses_with("put").len(), 3);
    assert_eq!(
        shown_until_quiet(&mut bob_device).await,
        texts[TICKETS_AT_ONCE..],
        "the waiting texts, in the order they were typed, each once"
    );
    for id in &ids {
        assert_eq!(alice_device.state(id), DeliveryState::Sent);
    }
}
