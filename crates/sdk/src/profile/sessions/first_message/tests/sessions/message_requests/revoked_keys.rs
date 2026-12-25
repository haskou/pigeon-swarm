// SPDX-License-Identifier: AGPL-3.0-only
//! The rows of the keys a stranger's list revokes (ADR 0011 section 2.6 point 6.5): they go in the
//! transaction that stores the list, with a list of the most entries, for an account that was no
//! contact before, and not at all when that transaction fails. The lists are really signed; the
//! rows of a revoked key are planted, as an earlier message, grant and send would have left them.

use pigeon_core::outbox::state::{DeliveryState, DropReason};
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, mothers::device_auth_public_key};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use pigeon_store::error::{ContactError, StoreError};

use super::{
    super::own_support::{holds_grant_in, plant_grant_in},
    *,
};
use crate::{
    error::StoreCause,
    profile::{CopyRoute, QueueCopy},
};

/// The device id the planted keys are listed under.
const OTHER_ID: u8 = 2;

fn device_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    (0..count).map(|_| device_auth_public_key()).collect()
}

/// The set of the first device of `from` alone.
fn first_device(from: &Sender) -> DeviceSet {
    let mut devices = DeviceSet::new();
    let id = from.device.account.device_id();
    devices.add(id, from.key.public_key().unwrap()).unwrap();
    devices
}

/// `devices` as the list `version` of the account of `from`.
fn signed_list(from: &Sender, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let identity = from.device.account.identity().unwrap();
    let identity_pq = from.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    crate::test_support::signing::device_list(&signer, version, devices).unwrap()
}

/// The list `version` of the account of `from` that holds its device and revokes `revoked`.
fn revoking_list(from: &Sender, version: u64, revoked: &[DeviceAuthPublicKey]) -> Vec<u8> {
    let mut devices = first_device(from);
    for key in revoked {
        devices.add(DeviceId::new(OTHER_ID).unwrap(), *key).unwrap();
        devices.revoke(key).unwrap();
    }
    signed_list(from, version, &devices)
}

/// `list` as a contact of `from` verifies it.
fn verified(from: &Sender, list: &[u8]) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(list, from.device.account.keys().unwrap(), None).unwrap()
}

/// The session, the grant and the queued copy that `bob` holds for one key of an account.
struct KeyRows {
    account: AccountId,
    key: DeviceAuthPublicKey,
    session: String,
    address: SessionRecordAddress,
    copy: QueueCopy,
}

impl KeyRows {
    /// Plants the three for `key`, which `from` lists beside its own device.
    fn plant(bob: &Receiver, from: &Sender, key: DeviceAuthPublicKey) -> Self {
        let id = DeviceId::new(OTHER_ID).unwrap();
        let mut devices = first_device(from);
        devices.add(id, key).unwrap();
        let device = verified(from, &signed_list(from, FIRST_VERSION, &devices))
            .active_device(id)
            .unwrap();
        let account = from.account_id();
        let session = bob
            .profile
            .plant_left_over_session_for_a_test(&account, &key);
        plant_grant_in(&bob.profile, &account, &key);
        let copy = QueueCopy::fresh(CopyRoute::Mailbox {
            network: b"public".to_vec(),
        });
        let now = bob.profile.outbox_now().unwrap();
        bob.profile
            .queue_copy_for_tests(&device, &copy, &[9; 64], now)
            .unwrap();
        Self {
            account,
            key,
            session,
            address: SessionRecordAddress::of(&device).unwrap(),
            copy,
        }
    }

    /// Whether the session and the grant are there, and the state of the copy.
    fn state(&self, bob: &Receiver) -> (bool, bool, Option<DeliveryState>) {
        let sessions = bob
            .profile
            .database
            .names_with_prefix(&format!("session.v1.{}", self.session))
            .unwrap();
        (
            !sessions.is_empty(),
            holds_grant_in(&bob.profile, &self.account, &self.key),
            bob.profile
                .queue_state(&self.address, &self.copy.id)
                .unwrap(),
        )
    }
}

#[test]
fn a_first_message_whose_list_revokes_the_most_keys_is_opened_and_the_rows_of_those_keys_are_gone()
{
    let bob = bob(1);
    let mut from = stranger(0);
    let revoked = device_keys(MAX_DEVICE_ENTRIES - 1);
    let list = revoking_list(&from, FIRST_VERSION, &revoked);
    from.device.own_list = verified(&from, &list);
    from.device.list_bytes = list;
    let planted =
        [revoked[0], *revoked.last().unwrap()].map(|key| KeyRows::plant(&bob, &from, key));
    for rows in &planted {
        let (session, grant, copy) = rows.state(&bob);
        assert!(session && grant);
        assert!(matches!(copy, Some(DeliveryState::Queued(_))));
    }

    arrives(&bob, &from, 0, 1);

    for rows in &planted {
        assert_eq!(
            rows.state(&bob),
            (
                false,
                false,
                Some(DeliveryState::Dropped(DropReason::Revoked))
            )
        );
    }
    let contact = bob.contact_of(&from).unwrap();
    assert_eq!(
        contact.device_list_crypto().devices().revoked().len(),
        MAX_DEVICE_ENTRIES - 1
    );
    assert!(session_bytes(&bob, &from) > 0, "the session of the message");
}

/// A linking stores the grants it carries also for accounts that are no contact of the profile,
/// so the first store of the contact cannot skip the rows of the keys its list revokes.
#[test]
fn a_grant_held_for_an_account_that_was_no_contact_goes_with_the_first_store_that_revokes_its_key()
{
    let bob = bob(0);
    let from = stranger(0);
    let revoked = device_keys(1);
    let live = from.key.public_key().unwrap();
    let account = from.account_id();
    plant_grant_in(&bob.profile, &account, &revoked[0]);
    plant_grant_in(&bob.profile, &account, &live);
    assert!(!holds_contact(&bob, &from));

    bob.profile
        .accept_contact_crypto(
            &account,
            &from.device.doc_bytes,
            &revoking_list(&from, FIRST_VERSION, &revoked),
        )
        .unwrap();

    assert!(!holds_grant_in(&bob.profile, &account, &revoked[0]));
    assert!(
        holds_grant_in(&bob.profile, &account, &live),
        "the grant of the live key"
    );
}

/// The notices of the removed devices are written after the rows were deleted, so a notices record
/// that does not decode fails the transaction with the deletions in it.
#[test]
fn a_write_that_fails_after_the_rows_were_deleted_keeps_every_row() {
    let bob = bob(0);
    let from = stranger(0);
    let account = from.account_id();
    let revoked = device_keys(2);
    let accept = |list: &[u8]| {
        bob.profile
            .accept_contact_crypto(&account, &from.device.doc_bytes, list)
    };
    accept(&from.device.list_bytes).unwrap();
    for key in &revoked {
        KeyRows::plant(&bob, &from, *key);
    }
    bob.profile
        .damage_contact_device_notices_for_a_test(&account);
    let before = every_row(&bob);

    let refused = accept(&revoking_list(&from, FIRST_VERSION + 1, &revoked));

    assert_eq!(
        refused.err(),
        Some(SdkError::Store(StoreCause(StoreError::Contact(
            ContactError::ContactDeviceNoticesMalformed
        ))))
    );
    assert!(every_row(&bob) == before, "nothing was changed");
}
