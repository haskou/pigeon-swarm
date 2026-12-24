// SPDX-License-Identifier: AGPL-3.0-only
//! A grant that died without a word (ADR 0021 section 2.6.2, rule 11), against the real
//! `pigeon-node` binary: the contact moved its mailbox to a new write key and no message of it says
//! so, while an acknowledgement for it waits in the outbox.

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_platform::clock::SystemClock;
use pigeon_sdk::messenger::Delivery;

use super::{
    delivery_ack::AheadClock,
    refused_ticket::PAST_THE_SECOND_WAIT,
    reseal::{Device, Party, granted},
    seen_message::shown_until_quiet,
};
use crate::support::{
    networks::network, node_process::NodeProcess, recording_connector::Recording,
    username::roles_of,
};

#[tokio::test(flavor = "multi_thread")]
async fn a_text_behind_an_acknowledgement_whose_grant_is_dead_arrives_once_and_in_order() {
    // The busy node raises the default request bucket, which would drop the late requests.
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let roles = roles_of(&address);
    let (alice, bob) = (
        Party::published_at(&[&address]).await,
        Party::published_at(&[&address]).await,
    );
    let alices_clock = Arc::new(AheadClock::default());
    let mut alice_device = Device::start(
        &alice,
        Recording::new(),
        &roles,
        Arc::clone(&alices_clock) as Arc<dyn Clock>,
    )
    .await;
    let mut bob_device = Device::on_the_system_clock(&bob, Recording::new(), &roles).await;
    granted(&mut alice_device, &mut bob_device).await;
    bob_device.next_control().await;
    alice_device.next_control().await;
    // Alice reads a text of Bob: its acknowledgement is queued and waits for its first try.
    bob_device.send(&alice_device.card, b"from bob").await;
    assert_eq!(alice_device.next_message().await, b"from bob");
    let held = alice_device.resend(&bob, &bob_device.card).await;
    assert_eq!((held.sent(), held.to_send()), (0, 1), "{held:?}");

    // Bob's mailbox gets a new write key at the node, and he writes nothing.
    let mailbox = bob.profile.mailbox_for_test(&network()).unwrap().unwrap();
    bob.profile
        .rotate_mailbox_for_test(&mailbox, &SystemClock)
        .unwrap();
    drop(
        bob_device
            .messenger
            .publish_inbox(&network(), &roles)
            .await
            .unwrap(),
    );
    for text in [b"one", b"two"] {
        let sent = alice_device.send(&bob_device.card, text).await;
        assert_eq!(sent.devices(), &[(bob.device, Delivery::Intro)]);
    }
    alices_clock.move_ahead(PAST_THE_SECOND_WAIT);
    let report = alice_device.resend(&bob, &bob_device.card).await;
    assert_eq!((report.sent(), report.to_send()), (0, 0), "{report:?}");

    assert_eq!(
        shown_until_quiet(&mut bob_device).await,
        [b"one".to_vec(), b"two".to_vec()]
    );
}
