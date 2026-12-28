// SPDX-License-Identifier: AGPL-3.0-only
//! A text that cannot be sealed yet is kept and sealed once its keys arrive (ADR 0021 section
//! 2.6.2, "Pending"), against the real `pigeon-node` binary: the card of the contact names only a
//! node nobody listens on, so no list or bundle can be fetched. The text is kept under local
//! protection and reported as queued; once a card with the live node reaches the drain, the text
//! is sealed, sent and read by the receiver once, under the id the keep gave it.

use pigeon_sdk::{ContactCard, DeliveryState, messenger::Delivery};

use super::{Device, bob_has_granted_alice, nodes::dead_address};
use crate::support::{
    contact::Contact, networks::network, node_process::NodeProcess, username::roles_of,
};

/// The card of `bob` whose only node nobody listens on.
fn card_with_no_live_node(bob: &Contact) -> ContactCard {
    ContactCard::new(&bob.account_id, &[dead_address(1)]).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_text_kept_while_no_node_of_the_card_answers_is_sealed_and_read_once_when_one_does()
{
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    // Alice added Bob as a contact: his list was fetched once, nothing was sent.
    alice_device
        .messenger
        .add_contact(&pigeon_sdk::NetworkId::public(), &bob_device.card)
        .await
        .unwrap();
    let dead = card_with_no_live_node(&bob);

    let kept = alice_device.send(&dead, b"hello bob").await;

    assert!(
        matches!(kept.devices(), [(_, Delivery::Queued)]),
        "{kept:?}"
    );
    assert!(!kept.taken_for_every_device());
    assert_eq!(kept.copies().len(), 1);
    let id = kept.copies()[0].id;
    assert_eq!(
        alice_device.messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Pending)
    );

    // A card whose node answers reaches the drain: the text is sealed under the id it had.
    let resent = alice_device
        .messenger
        .resend_queued(
            &mut alice_device.inbox,
            &bob.account_id,
            &bob_device.card,
            &network(),
        )
        .await
        .unwrap();

    assert_eq!((resent.sent(), resent.still_queued()), (1, 0), "{resent:?}");
    assert_eq!(
        alice_device.messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Sent)
    );
    assert_eq!(bob_device.next_message().await, b"hello bob");
    let again = alice_device
        .messenger
        .resend_queued(
            &mut alice_device.inbox,
            &bob.account_id,
            &bob_device.card,
            &network(),
        )
        .await
        .unwrap();
    assert_eq!(
        (again.sent(), again.still_queued()),
        (0, 0),
        "a sealed text is not sealed again"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_text_kept_for_a_contact_that_granted_a_mailbox_is_sealed_for_it_once_a_node_answers() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    let dead = card_with_no_live_node(&bob);

    let kept = alice_device.send(&dead, b"second").await;

    assert!(
        matches!(kept.devices(), [(_, Delivery::Queued)]),
        "{kept:?}"
    );
    let id = kept.copies()[0].id;
    assert_eq!(
        alice_device.messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Pending)
    );

    let resent = alice_device
        .messenger
        .resend_queued(
            &mut alice_device.inbox,
            &bob.account_id,
            &bob_device.card,
            &network(),
        )
        .await
        .unwrap();

    assert_eq!(resent.sent(), 1, "{resent:?}");
    assert_eq!(
        alice_device.messenger.outbox_state(&id).unwrap(),
        Some(DeliveryState::Sent)
    );
    assert_eq!(bob_device.next_message().await, b"second");
}
