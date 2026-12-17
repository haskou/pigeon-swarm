// SPDX-License-Identifier: AGPL-3.0-only
//! Garbage in the own queues: a blob that can never open is confirmed by the
//! receiver and deleted by the real node, whichever shape the garbage has and
//! whoever wrote it (ADR 0021 section 4, "A grantee that spams": the blob and
//! byte cap of the mailbox are given back). The node deletes only a blob whose
//! digest the confirm names, so an empty queue afterwards also shows that the
//! receiver named the digest of the exact bytes it read.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use crate::support::ids::{lower_device, lower_list};
use pigeon_core::envelope::Envelope;
use pigeon_crypto::{
    account::{IdentityPqKeyHash, claim::ClaimedPqKeyHash},
    device::DeviceId,
    identity_pq::IdentityPqPublicKey,
    identity_records::device_list::RemoteDevice,
};
use pigeon_libp2p_client::{
    Libp2pConnector,
    libp2p_node::{ClassN, Libp2pNode},
};
use pigeon_platform::clock::ManualClock;
use pigeon_sdk::port::IntroNode as _;

use super::support::{
    Contact, Device, bob_has_granted_alice, intro_blobs, mailbox_blobs, roles_of, write_as_grantee,
};
use crate::support::{TestSender, node_process::NodeProcess};

/// `len` bytes from a fixed xorshift stream: no two shapes share bytes, and no
/// test draws from the system generator.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

/// A readable header that names `owner` over a ciphertext no session made: its
/// identity key, and the `pq_key_hash` of its published `IdentityDoc` as the
/// claim, so the header names `owner`'s account.
fn forged_header_naming(owner: &Contact, ciphertext: Vec<u8>) -> Vec<u8> {
    let account = owner
        .profile
        .device_account()
        .unwrap()
        .account_id()
        .unwrap();
    let records = owner.profile.published_records(&account).unwrap().unwrap();
    let pq = IdentityPqPublicKey::from_bytes(
        records
            .identity_doc()
            .keys()
            .identity_pq_public_key()
            .as_bytes(),
    )
    .unwrap();
    let pq_key_hash = *IdentityPqKeyHash::of(&pq).as_bytes();
    Envelope {
        sender_identity: owner.identity,
        sender_claim: ClaimedPqKeyHash::from_bytes(pq_key_hash),
        sender_device: lower_device(owner.device),
        ciphertext,
    }
    .encode()
}

fn remote_device_of(contact: &Contact) -> RemoteDevice {
    let records = contact
        .profile
        .published_records(&contact.account_id)
        .unwrap()
        .unwrap();
    lower_list(records.kept_list(), &contact.keys)
        .active_device(DeviceId::new(1).unwrap())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_garbage_blob_from_a_grantee_is_confirmed_and_deleted() {
    let (_node, address) = NodeProcess::busy_identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut alice_device = Device::start(&alice, Libp2pConnector, &roles).await;
    let mut bob_device = Device::start(&bob, Libp2pConnector, &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    // Random bytes, padded garbage of a bucket, and a forged header that names
    // Alice, a verified contact of Bob, on a ciphertext she never made.
    let garbage = [
        noise(5_000, 1),
        noise(4_096, 2),
        forged_header_naming(&alice, noise(1_000, 3)),
        forged_header_naming(&alice, noise(14_000, 4)),
    ];
    for blob in &garbage {
        write_as_grantee(&address, &bob, blob.clone())
            .await
            .unwrap();
    }
    assert_eq!(mailbox_blobs(&address, &bob).await.len(), garbage.len());

    let outcome = bob_device.inbox.poll().await.unwrap();

    assert!(outcome.is_none(), "garbage opens as nothing");
    assert!(
        mailbox_blobs(&address, &bob).await.is_empty(),
        "the node deleted what the receiver confirmed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_garbage_intro_blob_is_confirmed_and_deleted_by_the_device_key_confirm() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let bob = Contact::published_at(&address).await;
    let mut bob_device = Device::start(&bob, Libp2pConnector, &roles_of(&address)).await;
    let garbage = noise(5_000, 5);
    {
        let sender = TestSender::new();
        let mut node = Libp2pNode::<ClassN>::connect(&address).await.unwrap();
        node.send_intro(&remote_device_of(&bob), garbage.clone(), sender.permit())
            .await
            .unwrap();
    }
    assert_eq!(intro_blobs(&address, &bob).await, vec![garbage]);

    let outcome = bob_device.inbox.poll().await.unwrap();

    assert!(outcome.is_none());
    assert!(
        intro_blobs(&address, &bob).await.is_empty(),
        "the node deleted the blob the device key confirmed"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_confirm_refused_for_its_time_is_sent_once_more_at_the_node_time() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let bob = Contact::published_at(&address).await;
    // A device whose clock is an hour ahead of the node: the node refuses the
    // time of the confirm and names its own, and the receiver signs again at it.
    let fast = Arc::new(ManualClock::at(
        SystemTime::now() + Duration::from_secs(3_600),
    ));
    let mut bob_device =
        Device::start_with_clock(&bob, Libp2pConnector, &roles_of(&address), fast).await;
    write_as_grantee(&address, &bob, noise(5_000, 6))
        .await
        .unwrap();

    let outcome = bob_device.inbox.poll().await.unwrap();

    assert!(outcome.is_none());
    assert!(
        mailbox_blobs(&address, &bob).await.is_empty(),
        "the second confirm, at the time the node named, deleted the blob"
    );
}
