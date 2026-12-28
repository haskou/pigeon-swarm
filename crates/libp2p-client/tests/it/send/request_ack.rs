// SPDX-License-Identifier: AGPL-3.0-only
//! The acknowledgement of a message request against the real `pigeon-node` binary (ADR 0021
//! section 2.6.2, "Owed acknowledgements"): a request a stranger sent is stored owed and nothing
//! goes back before the user accepts it; once the sender is accepted and a grant of its mailbox is
//! held, the acknowledgement is queued once, held back by the first delay of the outbox, and sent
//! by the drain into the sender's mailbox, where its copy reads as acknowledged.

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_sdk::{DeliveryState, ResendReport, messenger::Delivery};

use super::{
    Device,
    delivery_ack::{AheadClock, PAST_THE_FIRST_DELAY},
};
use crate::support::{
    contact::Contact, networks::network, node_process::NodeProcess, username::roles_of,
};

/// Bob's drain of the queue toward Alice, as the messenger runs it.
async fn drain<'a>(
    bob: &mut Device<'a, Libp2pConnector>,
    alice: &Device<'a, Libp2pConnector>,
) -> ResendReport {
    bob.messenger
        .resend_queued(
            &mut bob.inbox,
            &alice.contact.account_id,
            &alice.card,
            &network(),
        )
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_is_acknowledged_once_after_the_acceptance_and_the_arrival_of_the_senders_grant()
{
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let bobs_clock = Arc::new(AheadClock::default());
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start_with_clock(
        &bob,
        crate::support::connector(),
        &roles,
        Arc::clone(&bobs_clock) as Arc<dyn Clock>,
    )
    .await;
    let request = alice_device.send(&bob_device.card, b"may I?").await;
    assert_eq!(request.devices(), &[(bob.device, Delivery::Intro)]);
    let id = request.copies()[0].id;
    assert_eq!(bob_device.next_message().await, b"may I?");

    // Read and not accepted: nothing is queued, however long Bob waits.
    bobs_clock.move_ahead(PAST_THE_FIRST_DELAY);
    let before = drain(&mut bob_device, &alice_device).await;
    assert_eq!((before.sent(), before.still_queued()), (0, 0), "{before:?}");
    assert_eq!(
        alice_device.messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Sent)
    );

    // The acceptance sends Bob's grant; Alice's answer brings hers, and with it the settle.
    let accepted = bob_device.accept(&alice_device.card).await;
    assert!(accepted.taken_for_every_device());
    alice_device.next_control().await;
    bob_device.next_control().await;
    assert_eq!(bob_device.grants_held(), 1, "Alice's grant arrived");

    bobs_clock.move_ahead(2 * PAST_THE_FIRST_DELAY);
    let sent = drain(&mut bob_device, &alice_device).await;
    assert_eq!(
        sent.sent(),
        1,
        "one acknowledgement for the one request: {sent:?}"
    );
    alice_device.next_control().await;
    assert_eq!(
        alice_device.messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Acknowledged)
    );
    let again = drain(&mut bob_device, &alice_device).await;
    assert_eq!(again.sent(), 0, "the entry was settled by the one queueing");
}
