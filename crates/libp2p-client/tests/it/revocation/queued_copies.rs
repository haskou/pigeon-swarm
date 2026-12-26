// SPDX-License-Identifier: AGPL-3.0-only
//! The durable outbox against real `pigeon-node` binaries (ADR 0021 section 2.6.2): a
//! copy no node took stays queued, is sent again after a restart, and is dropped by a real
//! revocation of its key: nothing reaches the revoked key or a new holder of its id. Two real
//! accounts, a real revoking `DeviceList` published at the node, the recording connector to see
//! what reached which node.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet, mothers,
};
use pigeon_libp2p_client::Libp2pConnector;
use pigeon_sdk::{
    ContactCard, DeliveryState, DroppedReason, RecordKind,
    directory::DirectoryClient,
    messenger::{Delivery, QueuedCopyRef, SendReport},
    port::DirectoryConnector,
};

use crate::send::{Device, bob_has_granted_alice};
use crate::support::{
    self,
    contact::Contact,
    ids::{lower_device, lower_devices},
    networks::network,
    node_process::NodeProcess,
    recording_connector::Recording,
    username::roles_of,
};

/// The card of Bob at the real node.
fn card_of(bob: &Contact, address: &str) -> ContactCard {
    ContactCard::new(&bob.account_id, &[address.to_owned()]).unwrap()
}

/// The one copy a send queued, asserting that it is the only one and is queued.
fn the_one_copy(report: &SendReport) -> QueuedCopyRef {
    assert!(
        matches!(report.devices(), [(_, Delivery::Queued)]),
        "{report:?}"
    );
    assert_eq!(report.copies().len(), 1);
    report.copies()[0]
}

/// The list of Bob's account at version 2 that revokes his device key, with a new key under the
/// id when `reuse_the_id` is set; published at `address`. Returns the new key.
async fn bob_revokes_his_key(
    bob: &Contact,
    address: &str,
    reuse_the_id: bool,
) -> Option<DeviceAuthPublicKey> {
    let records = bob
        .profile
        .published_records(&bob.account_id)
        .unwrap()
        .unwrap();
    let mut devices = lower_devices(records.kept_list(), &bob.account);
    let id = lower_device(bob.device);
    let key = devices.active_key(id).unwrap();
    devices.revoke(&key).unwrap();
    let newcomer = reuse_the_id.then(mothers::device_auth_public_key);
    if let Some(newcomer) = newcomer {
        devices.add(id, newcomer).unwrap();
    }
    publish_list(bob, address, 2, &devices).await;
    newcomer
}

async fn publish_list(bob: &Contact, address: &str, version: u64, devices: &DeviceSet) {
    DirectoryClient::new(
        crate::support::connector()
            .connect_directory(pigeon_sdk::port::NetworkEntry::public(), address)
            .await
            .unwrap(),
    )
    .publish_record(
        RecordKind::DeviceList,
        support::signed_device_list(&bob.account, version, devices),
        support::TestSender::new().permit(),
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_copy_queued_for_a_key_that_a_real_revocation_then_removes_is_dropped_and_never_sent() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, recording.clone(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    let card = card_of(&bob, &address);
    // The node the grant names does not answer the `Put`, so the copy stays queued.
    recording.fail_puts();
    let copy = the_one_copy(&alice_device.send(&card, b"for the old key").await);
    let state = |device: &Device<'_, Recording>| device.messenger.outbox_state(&copy.id).unwrap();
    assert_eq!(state(&alice_device), Some(DeliveryState::Queued));
    bob_revokes_his_key(&bob, &address, false).await;
    recording.clear();

    let report = alice_device
        .messenger
        .resend_queued(&mut alice_device.inbox, &bob.account_id, &card, &network())
        .await
        .unwrap();

    assert_eq!(
        (report.sent(), report.still_queued(), report.dropped()),
        (0, 0, 0),
        "the fetch of the list dropped the copy before the resend ran"
    );
    assert_eq!(
        state(&alice_device),
        Some(DeliveryState::Dropped(DroppedReason::Revoked)),
        "the revocation ended the copy: it is read by its id as dropped, not as never queued"
    );
    assert!(recording.addresses_with("put").is_empty(), "no Put");
    assert!(
        recording.addresses_with("send_intro").is_empty(),
        "no intro"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_holder_of_the_id_of_a_revoked_key_gets_neither_the_copy_nor_a_message_of_it() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, recording.clone(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    let card = card_of(&bob, &address);
    // The node the grant names does not answer the `Put`, so the copy stays queued.
    recording.fail_puts();
    let copy = the_one_copy(&alice_device.send(&card, b"for the old key").await);
    bob_revokes_his_key(&bob, &address, true).await.unwrap();
    recording.clear();

    let report = alice_device
        .messenger
        .resend_queued(&mut alice_device.inbox, &bob.account_id, &card, &network())
        .await
        .unwrap();

    assert_eq!((report.sent(), report.still_queued()), (0, 0));
    assert_eq!(
        alice_device.messenger.outbox_state(&copy.id).unwrap(),
        Some(DeliveryState::Dropped(DroppedReason::Revoked)),
        "the copy for the old key reads as dropped by its id, whoever holds the device id now"
    );
    assert!(recording.addresses_with("put").is_empty(), "no Put");
    assert!(
        recording.addresses_with("send_intro").is_empty(),
        "no intro"
    );
    let held = alice.profile.contact(&bob.account_id).unwrap().unwrap();
    assert_eq!(
        held.device_list().version(),
        2,
        "Alice holds the list that names the new holder, which has no copy to get"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_copy_that_no_node_took_is_sent_once_after_a_restart() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    let copy = {
        let recording = Recording::new();
        let mut alice_device = Device::start(&alice, recording.clone(), &roles).await;
        bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
        // The node the grant names does not answer the `Put`, so the copy stays queued.
        recording.fail_puts();
        the_one_copy(
            &alice_device
                .send(&card_of(&bob, &address), b"kept across a restart")
                .await,
        )
    };
    let alice = alice.reopen();
    let mut alice_device = Device::start(&alice, crate::support::connector(), &roles).await;
    let state =
        |device: &Device<'_, Libp2pConnector>| device.messenger.outbox_state(&copy.id).unwrap();
    assert_eq!(
        state(&alice_device),
        Some(DeliveryState::Queued),
        "kept by the file"
    );

    let report = alice_device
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
        (report.sent(), report.still_queued(), report.failed()),
        (1, 0, 0)
    );
    assert_eq!(state(&alice_device), Some(DeliveryState::Sent));
    assert_eq!(bob_device.next_message().await, b"kept across a restart");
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
        (
            again.sent(),
            again.still_queued(),
            again.failed(),
            again.dropped()
        ),
        (0, 0, 0, 0),
        "a copy a node took is sent once"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resend_that_no_node_answers_keeps_the_copy_and_waits_before_the_next_try() {
    let (_node, address) = NodeProcess::identities_and_mailboxes();
    let (alice, bob) = (
        Contact::published_at(&address).await,
        Contact::published_at(&address).await,
    );
    let roles = roles_of(&address);
    let recording = Recording::new();
    let mut alice_device = Device::start(&alice, recording.clone(), &roles).await;
    let mut bob_device = Device::start(&bob, crate::support::connector(), &roles).await;
    bob_has_granted_alice(&mut alice_device, &mut bob_device).await;
    let card = card_of(&bob, &address);
    // The node the grant names does not answer the `Put`.
    recording.fail_puts();
    let copy = the_one_copy(&alice_device.send(&card, b"waits").await);

    let first = alice_device
        .messenger
        .resend_queued(&mut alice_device.inbox, &bob.account_id, &card, &network())
        .await
        .unwrap();
    let second = alice_device
        .messenger
        .resend_queued(&mut alice_device.inbox, &bob.account_id, &card, &network())
        .await
        .unwrap();

    assert_eq!((first.sent(), first.still_queued()), (0, 1));
    assert_eq!(
        (second.sent(), second.still_queued()),
        (0, 0),
        "the address waits: nothing was tried"
    );
    assert_eq!(
        alice_device.messenger.outbox_state(&copy.id).unwrap(),
        Some(DeliveryState::Queued)
    );
}
