// SPDX-License-Identifier: AGPL-3.0-only
//! The reload of a contact list from what a record stores (ADR 0011 section
//! 2.6, merge list, point 5): which lists need a reload guard, and that a guard
//! which would let the rebuilt list admit more than the joined list is refused
//! before anything is written. The lists are really signed; the profile and the
//! restart are the tests of `profile::stored_contacts`.
//!
//! These tests reach the unsigned rebuilds only through `reload`, `guard_pairs`
//! and `ensure_rebuilds`: the module is their one caller.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    error::RecordError,
    identity::IdentityPrivateKey,
    identity_pq::IdentityPqKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    seed::Seed,
};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::*;
use crate::error::SdkError;
use pigeon_store::error::ContactError;

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// An account that signs lists.
struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl Account {
    fn new() -> Self {
        let seed = Seed::from_provisioning(SEED).unwrap();
        Self {
            identity: seed.identity().unwrap(),
            identity_pq: seed.identity_pq().unwrap(),
        }
    }

    fn signed(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        let signer = RecordSigner::new(&self.identity, &self.identity_pq).unwrap();
        crate::test_signing::device_list(&signer, version, devices).unwrap()
    }

    /// `bytes` verified and joined to `known`.
    fn verify(&self, bytes: &[u8], known: Option<&VerifiedDeviceList>) -> VerifiedDeviceList {
        let signer = RecordSigner::new(&self.identity, &self.identity_pq).unwrap();
        VerifiedDeviceList::verify(bytes, signer.keys(), known).unwrap()
    }
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).unwrap()
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// A set of listed devices, each `(id, key)` added by the owner's operation.
fn listed(entries: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key) in entries {
        set.add(id(*number), *key).unwrap();
    }
    set
}

fn malformed() -> SdkError {
    SdkError::Store(StoreError::Contact(ContactError::ContactMalformed))
}

/// The joined list of the standby case: version 10 lists K1 and the larger key
/// under id 2, the fork version 21 lists K1 and the smaller key under id 2, and
/// the join keeps the larger key active. Returns the joined list, the newest
/// list verified alone, and the larger key.
fn standby_case(
    account: &Account,
) -> (VerifiedDeviceList, VerifiedDeviceList, DeviceAuthPublicKey) {
    let (first, second) = (new_key(), new_key());
    let (small, large) = if first.serialize() < second.serialize() {
        (first, second)
    } else {
        (second, first)
    };
    let k1 = new_key();
    let held = account.verify(&account.signed(10, &listed(&[(1, k1), (2, large)])), None);
    let fork = account.signed(21, &listed(&[(1, k1), (2, small)]));
    let joined = account.verify(&fork, Some(&held));
    let newest = account.verify(&fork, None);
    assert_eq!(joined.devices().active_key(id(2)), Some(large));
    (joined, newest, large)
}

#[test]
fn a_guard_that_drops_a_pin_is_refused_before_the_write() {
    let account = Account::new();
    let (joined, newest, large) = standby_case(&account);
    let pairs = joined.reload_pairs(&newest).unwrap();
    // Control: the pairs the joined list gives rebuild a list that admits no more.
    let honest = Some((pairs.allowed(), pairs.pinned()));
    assert_eq!(
        ensure_rebuilds(&joined, newest.clone(), &[], honest),
        Ok(())
    );

    // A guard that no longer pins the larger key, the holder of id 2 in the
    // joined list: the rebuild lacks a key the joined list holds.
    let without_the_pin: Vec<RevokedEntry> = pairs
        .pinned()
        .iter()
        .filter(|(_, key)| *key != large)
        .copied()
        .collect();
    assert_eq!(without_the_pin.len(), pairs.pinned().len() - 1);
    let tampered = Some((pairs.allowed(), without_the_pin.as_slice()));

    let refused = ensure_rebuilds(&joined, newest, &[], tampered);

    assert_eq!(refused, Err(malformed()));
}

#[test]
fn a_list_a_plain_rebuild_gives_back_needs_no_guard() {
    let account = Account::new();
    let list = account.verify(
        &account.signed(10, &listed(&[(1, new_key()), (2, new_key())])),
        None,
    );

    let needed = guard_pairs(&list, &list, &[]).unwrap();

    assert_eq!(needed, None);
}

/// A joined list that holds the entry cap: K1 and D active, 1022 revoked
/// fillers (version 10), then a newer list (version 21) that lists K1, revokes
/// D and lists a new device X: the union passes the cap, so the join keeps the
/// held entries and takes the tombstone of D only. Returns the joined list, the
/// newest list verified alone and K1.
fn list_at_the_cap(
    account: &Account,
) -> (VerifiedDeviceList, VerifiedDeviceList, DeviceAuthPublicKey) {
    let (k1, device_d, new_device) = (new_key(), new_key(), new_key());
    let mut devices = listed(&[(1, k1), (5, device_d)]);
    for _ in 0..MAX_DEVICE_ENTRIES - 2 {
        let filler = new_key();
        devices.add(id(2), filler).unwrap();
        devices.revoke(&filler).unwrap();
    }
    let held = account.verify(&account.signed(10, &devices), None);
    assert_eq!(held.held_entry_count(), MAX_DEVICE_ENTRIES);

    let mut newer = listed(&[(1, k1), (5, device_d), (3, new_device)]);
    newer.revoke(&device_d).unwrap();
    let bytes = account.signed(21, &newer);
    let joined = account.verify(&bytes, Some(&held));
    assert_eq!(joined.devices().status(&new_device), None);
    (joined, account.verify(&bytes, None), k1)
}

#[test]
fn a_plain_rebuild_over_the_cap_needs_a_guard() {
    let account = Account::new();
    let (joined, newest, k1) = list_at_the_cap(&account);
    let stored = revoked_set(&joined).unwrap();

    // The plain rebuild does not fit: the newest list's own entries and the
    // stored revoked keys pass the cap.
    let plain = reload(newest.clone(), &stored, None);
    assert_eq!(
        plain.err(),
        Some(SdkError::PeerRecord(RecordError::DeviceListFull))
    );

    let needed = guard_pairs(&joined, &newest, &stored).unwrap().unwrap();
    assert_eq!(needed.allowed(), &[(id(1), k1)]);
    assert_eq!(needed.pinned(), []);
    let guard = Some((needed.allowed(), needed.pinned()));
    assert_eq!(ensure_rebuilds(&joined, newest, &stored, guard), Ok(()));
}
