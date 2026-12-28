// SPDX-License-Identifier: AGPL-3.0-only
//! What the sweep of the revoked keys deletes and what it leaves (ADR 0011
//! section 2.6 point 6.5): the session, the grant and the queued copy of a
//! revoked key go, those of the live key of the same contact stay, and a stored
//! key that is not canonical hides no other. Real profiles and signed lists; the
//! rows of the revoked key are planted back, as a crash would leave them.

use pigeon_core::outbox::state::{CopyKind, DeliveryState, DropReason};
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, identity_records::device_list::RemoteDevice,
};
use pigeon_store::error::{ContactError, StoreError};

use super::{
    confirmation::{alices_devices, alices_list},
    own_support::{holds_grant, plant_grant},
    revoked_support::*,
    *,
};
use crate::{
    error::StoreCause,
    profile::{CopyRoute, QueueCopy},
};

/// A second device of a contact that its next list revokes.
pub(super) struct Sibling {
    pub(super) device: RemoteDevice,
    pub(super) row_name: String,
}

impl Sibling {
    fn key(&self) -> &DeviceAuthPublicKey {
        self.device.key()
    }
}

/// `owner` learns that the account of `peer` had the devices `ids` beside its
/// own and then revoked them: the revoked devices.
pub(super) fn learn_revoked_siblings(owner: &Party, peer: &Party, ids: &[u8]) -> Vec<Sibling> {
    let mut devices = alices_devices(peer);
    for id in ids {
        devices
            .add(
                DeviceId::new(*id).unwrap(),
                pigeon_crypto::mothers::device_auth_public_key(),
            )
            .unwrap();
    }
    let listing = alices_list(peer, FIRST_VERSION + 1, &devices);
    let contact = learn(owner, peer, &listing).unwrap();
    let siblings: Vec<Sibling> = ids
        .iter()
        .map(|id| {
            let device = contact
                .device_list_crypto()
                .active_device(DeviceId::new(*id).unwrap())
                .unwrap();
            let row_name = row_name_under(&peer.account_id(), device.key(), *id);
            Sibling { device, row_name }
        })
        .collect();
    for sibling in &siblings {
        devices.revoke(sibling.key()).unwrap();
    }
    let revoking = alices_list(peer, FIRST_VERSION + 2, &devices);
    learn(owner, peer, &revoking).unwrap();
    siblings
}

/// `owner` holds a grant of `device` and a copy queued for it.
pub(super) fn plant_grant_and_copy(owner: &Party, device: &RemoteDevice) -> QueueCopy {
    plant_grant(owner, device.account_id(), device.key());
    let copy = QueueCopy::fresh(CopyRoute::Mailbox {
        network: b"public".to_vec(),
    });
    let now = owner.profile.outbox_now().unwrap();
    owner
        .profile
        .queue_copy_for_tests(device, &copy, &[9; 64], now)
        .unwrap();
    copy
}

pub(super) fn copy_state(
    owner: &Party,
    device: &RemoteDevice,
    copy: &QueueCopy,
) -> Option<DeliveryState> {
    let address = SessionRecordAddress::of(device).unwrap();
    owner.profile.queue_state(&address, &copy.id).unwrap()
}

/// Alice with a real session with Bob.
pub(super) async fn alice_with_a_session() -> (Party, Party, Vec<u8>) {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    send(&alice, &mut bob, b"hello").await.unwrap();
    let row = alice.row_for(&bob).unwrap();
    (alice, bob, row)
}

#[tokio::test]
async fn the_sweep_deletes_the_session_the_grant_and_the_queued_copy_of_a_revoked_key() {
    let (mut alice, bob, row) = alice_with_a_session().await;
    let live = bob.remote();
    let revoked = learn_revoked_siblings(&alice, &bob, &[9]).remove(0);
    plant(&alice, &revoked.row_name, &row);
    let revoked_copy = plant_grant_and_copy(&alice, &revoked.device);
    let live_copy = plant_grant_and_copy(&alice, &live);

    alice.restart();
    alice.profile.sweep_contacts().unwrap();

    assert!(value_at(&alice, &revoked.row_name).is_none(), "the session");
    assert!(
        !holds_grant(&alice, &bob.account_id(), revoked.key()),
        "the grant"
    );
    assert_eq!(
        copy_state(&alice, &revoked.device, &revoked_copy),
        Some(DeliveryState::Dropped(DropReason::Revoked)),
        "the queued copy"
    );
    // The live key of the same contact keeps the three.
    assert_eq!(alice.row_for(&bob), Some(row));
    assert!(holds_grant(&alice, &bob.account_id(), live.key()));
    assert_eq!(
        copy_state(&alice, &live, &live_copy),
        Some(DeliveryState::Queued(CopyKind::Control))
    );
}

#[tokio::test]
async fn it_deletes_beside_a_bad_key() {
    let (mut alice, bob, row) = alice_with_a_session().await;
    let revoked = learn_revoked_siblings(&alice, &bob, &[8, 9]);
    let [found, damaged] = revoked.as_slice() else {
        panic!("two revoked devices");
    };
    plant(&alice, &found.row_name, &row);
    alice
        .profile
        .make_revoked_key_bad_for_tests(&bob.account_id(), damaged.key());
    assert_eq!(
        alice.profile.contact_crypto(&bob.account_id()).err(),
        Some(contact_malformed()),
        "a read that returns the keys refuses the contact"
    );

    alice.restart();
    alice.profile.sweep_contacts().unwrap();

    assert!(value_at(&alice, &found.row_name).is_none());
    assert_eq!(alice.row_for(&bob), Some(row), "the live key keeps its row");
}

#[tokio::test]
async fn a_send_to_a_contact_with_a_bad_key_is_refused_and_the_next_account_is_still_sent_to() {
    let alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    let mut carol = party("carol", 3).await;
    for peer in [&mut bob, &mut carol] {
        send(&alice, peer, b"hello").await.unwrap();
        plant_grant_and_copy(&alice, &peer.remote());
    }
    let revoked = learn_revoked_siblings(&alice, &bob, &[9]).remove(0);
    alice
        .profile
        .make_revoked_key_bad_for_tests(&bob.account_id(), revoked.key());

    let mut listed: Vec<AccountId> = alice
        .profile
        .accounts_to_send()
        .unwrap()
        .into_iter()
        .map(|(account, _)| account)
        .collect();
    listed.sort_unstable_by_key(|account| *account.as_bytes());

    let mut both = [bob.account_id(), carol.account_id()];
    both.sort_unstable_by_key(|account| *account.as_bytes());
    assert_eq!(listed, both);
    assert_eq!(
        send(&alice, &mut bob, b"again").await.err(),
        Some(contact_malformed())
    );
    assert!(send(&alice, &mut carol, b"again").await.is_ok());
}

fn contact_malformed() -> SdkError {
    SdkError::Store(StoreCause(StoreError::Contact(
        ContactError::ContactMalformed,
    )))
}
