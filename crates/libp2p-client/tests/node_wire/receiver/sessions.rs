// SPDX-License-Identifier: AGPL-3.0-only
//! Honest messages on the real node: a first message opens on the records it
//! carries and is deleted only after the caller took it, a message that arrives
//! before its predecessor opens and so does the predecessor, and a delivered
//! blob that a restarted receiver reads again is a replay: confirmed, deleted
//! and shown to nobody.

use super::support::{
    Contact, Device, bob_has_granted_alice, intro_blobs, mailbox_blobs, roles_of, write_as_grantee,
};
use crate::support::{node_process::NodeProcess, recording_connector::Recording};

#[tokio::test(flavor = "multi_thread")]
async fn a_first_message_from_a_new_contact_device_opens_on_its_attached_records() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    alice_device
        .send(&bob_device.card, b"hello, a stranger")
        .await;

    // Bob knows nothing of Alice: the first poll opens it from the records the
    // message carries, with no fetch and nothing refused.
    let text = bob_device.polled_message().await;

    assert_eq!(text, b"hello, a stranger");
    assert_eq!(
        intro_blobs(&address, &bob).await.len(),
        1,
        "the blob stays at the node until the caller took the message"
    );

    bob_device.inbox.confirm_delivered().await.unwrap();

    assert!(
        intro_blobs(&address, &bob).await.is_empty(),
        "the node deleted the blob by the digest of the bytes the receiver read"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ratchet_message_read_before_its_predecessor_opens_and_the_predecessor_opens_after() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, recording.clone(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    // Alice writes two messages of one chain; the node gets them in the other
    // order, as a replica or a slow network may deliver them.
    recording.hold_puts();
    alice_device.send(&bob_device.card, b"second").await;
    alice_device.send(&bob_device.card, b"third").await;
    let held = recording.held_puts();
    assert_eq!(held.len(), 2, "both sends were held back");
    for (_, blob) in held.iter().rev() {
        write_as_grantee(&address, &bob, blob.clone())
            .await
            .unwrap();
    }

    let first_read = bob_device.polled_message().await;
    let second_read = bob_device.polled_message().await;

    assert_eq!(first_read, b"third", "the later message opens first");
    assert_eq!(second_read, b"second", "and the earlier one after it");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delivered_first_message_read_again_after_a_restart_is_confirmed_and_shows_nothing() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    alice_device
        .send(&bob_device.card, b"hello, a stranger")
        .await;
    assert_eq!(bob_device.polled_message().await, b"hello, a stranger");
    // The process ends before the confirm goes out.
    assert_eq!(intro_blobs(&address, &bob).await.len(), 1);
    bob_device.restart_receiver().await;

    let shown = bob_device.inbox.poll().await.unwrap();

    assert!(shown.is_none(), "a replay shows nothing");
    assert!(
        intro_blobs(&address, &bob).await.is_empty(),
        "the replay was confirmed and deleted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delivered_established_message_read_again_after_a_restart_is_confirmed_and_shows_nothing()
{
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    alice_device
        .send(&bob_device.card, b"after the grant")
        .await;
    assert_eq!(bob_device.polled_message().await, b"after the grant");
    assert_eq!(mailbox_blobs(&address, &bob).await.len(), 1);
    bob_device.restart_receiver().await;

    let shown = bob_device.inbox.poll().await.unwrap();

    assert!(shown.is_none(), "a replay shows nothing");
    assert_eq!(mailbox_blobs(&address, &bob).await, Vec::<Vec<u8>>::new());
}
