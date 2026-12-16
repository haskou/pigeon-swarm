// SPDX-License-Identifier: AGPL-3.0-only
//! The linking-only read of the receiver (`Receiver::poll_linking`, the read of
//! `approve-link` while it waits for the new device) against the real node: an
//! ordinary message is left at the node, unconfirmed, and the next poll shows
//! it; a full page of blobs that the linking state leaves alone ends the wait
//! with a typed refusal and deletes nothing, and a normal poll then confirms
//! what can never open.

use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassN, Libp2pNode},
};
use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;
use pigeon_sdk::error::SdkError;

use super::support::{Contact, Device, bob_has_granted_alice, mailbox_blobs, roles_of, write_on};
use crate::support::{networks::network, node_process::NodeProcess};

/// The requests a second the node serves to one connection: four pages of a
/// read, so the 64 writes of the grantee are never over the bucket.
const REQUESTS_SERVED: usize = 4 * MAX_GET_BLOBS;

#[tokio::test(flavor = "multi_thread")]
async fn an_ordinary_message_is_left_at_the_node_by_the_linking_only_read_and_shown_by_the_next_poll()
 {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes_at(REQUESTS_SERVED);
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, Libp2pConnector, &roles).await;
    let mut bob_device = Device::start(&bob, Libp2pConnector, &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    alice_device
        .send(&bob_device.card, b"an ordinary message")
        .await;
    assert_eq!(mailbox_blobs(&address, &bob).await.len(), 1);

    for _ in 0..3 {
        assert_eq!(bob_device.inbox.poll_linking().await.unwrap(), None);
    }

    assert_eq!(
        mailbox_blobs(&address, &bob).await.len(),
        1,
        "the linking-only read confirmed nothing"
    );

    let shown = bob_device.polled_message().await;

    assert_eq!(shown, b"an ordinary message");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_page_without_a_linking_blob_is_refused_and_a_normal_poll_confirms_it() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes_at(REQUESTS_SERVED);
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, Libp2pConnector, &roles).await;
    let mut bob_device = Device::start(&bob, Libp2pConnector, &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    let mailbox_id = bob
        .profile
        .mailbox_for_test(&network())
        .unwrap()
        .unwrap()
        .mailbox_id();
    let mut grantee = Libp2pNode::<ClassN>::connect(&address).await.unwrap();
    for index in 0..MAX_GET_BLOBS {
        let garbage = vec![u8::try_from(index).unwrap(); 4_096];
        write_on(&mut grantee, mailbox_id, &garbage, &bob)
            .await
            .unwrap();
    }
    assert_eq!(mailbox_blobs(&address, &bob).await.len(), MAX_GET_BLOBS);
    // The 64 writes take longer than the idle timeout of a connection on a loaded host, so
    // the connection of the reader is made now, not before them.
    bob_device.restart_receiver().await;

    let refused = bob_device.inbox.poll_linking().await;

    assert_eq!(refused, Err(SdkError::OwnMailboxPageFull));
    assert_eq!(
        mailbox_blobs(&address, &bob).await.len(),
        MAX_GET_BLOBS,
        "nothing was confirmed or lost"
    );

    let normal = bob_device.inbox.poll().await.unwrap();

    assert!(normal.is_none(), "the page holds nothing that opens");
    assert_eq!(
        mailbox_blobs(&address, &bob).await.len(),
        0,
        "the normal poll confirms and deletes what can never open"
    );
}
