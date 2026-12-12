// SPDX-License-Identifier: AGPL-3.0-only
//! The first page of an answer is no limit (ADR 0021 section 4, "A grantee that
//! spams"): one grantee writes 64 blobs that never open, which fill the first
//! page the node serves, the receiver confirms and deletes them in the round it
//! reads them, and the 65th, an honest message, is read by the next poll.
//!
//! The intro side of the same case has its test in the unit tests of the
//! receiver (`messenger::receiver::tests::window`): a real node counts tickets
//! per source prefix, and every connection of a test comes from one loopback
//! prefix, so 64 blobs in one intro queue need 13 prefixes (ADR 0025, R2).

use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassN, Libp2pNode},
};
use pigeon_proto::mailbox_v1::limits::MAX_GET_BLOBS;

use super::support::{Contact, Device, bob_has_granted_alice, mailbox_blobs, roles_of, write_on};
use crate::support::{networks::network, node_process::NodeProcess};

/// The requests a second the node serves to one connection in this test: four
/// pages of a read, so the 64 writes of the grantee are never over the bucket,
/// also when the bucket an earlier connection of the loopback prefix left parked
/// was spent in part.
const REQUESTS_SERVED: usize = 4 * MAX_GET_BLOBS;

#[tokio::test(flavor = "multi_thread")]
async fn a_first_page_of_64_never_opening_blobs_is_confirmed_and_the_65th_is_read_on_the_next_poll()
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
    // One grantee, one connection, 64 blobs of garbage of a bucket each.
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
    // The 64 writes take longer than the idle timeout of a connection on a loaded host, so
    // the connections of the two devices are made now, not before them.
    alice_device.restart_receiver().await;
    bob_device.restart_receiver().await;
    // The honest message is the 65th blob of the mailbox.
    alice_device.send(&bob_device.card, b"the 65th").await;
    assert_eq!(mailbox_blobs(&address, &bob).await.len(), MAX_GET_BLOBS);

    let first = bob_device.inbox.poll().await.unwrap();

    assert!(first.is_none(), "the page holds nothing that opens");
    assert_eq!(
        mailbox_blobs(&address, &bob).await.len(),
        1,
        "the 64 blobs are deleted, the honest one is left"
    );

    let second = bob_device.polled_message().await;

    assert_eq!(second, b"the 65th");
}
