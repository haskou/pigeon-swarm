// SPDX-License-Identifier: AGPL-3.0-only
//! The reload of a contact list from what a record stores (ADR 0011 section
//! 2.6, merge list, point 5): which lists need a reload guard, and that a state
//! which would let the rebuilt list admit more than the joined list is refused
//! before anything is written. The lists are really signed; the profile and the
//! restart are the tests of `profile::stored_contacts`.
//!
//! The state of a joined list is made by `VerifiedDeviceList::reload_state`;
//! the tests name no raw set (this crate has no constructor of one).

use crate::test_support::seed::device_id as id;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::device_list::{DeviceSet, DeviceStatus},
    mothers::{self, Account},
};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::*;
use pigeon_store::error::ContactError;

use crate::error::{RecordCause, SdkError, StoreCause};

fn alice() -> Account {
    Account::of(mothers::provisioning_a())
}

/// The list `devices` at `version`, signed by `account`.
fn signed(account: &Account, version: u64, devices: &DeviceSet) -> Vec<u8> {
    crate::test_support::signing::device_list(&account.signer(), version, devices).unwrap()
}

/// `bytes` verified and joined to `known`.
fn verify(
    account: &Account,
    bytes: &[u8],
    known: Option<&VerifiedDeviceList>,
) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(bytes, account.keys(), known).unwrap()
}

fn new_key() -> DeviceAuthPublicKey {
    mothers::device_auth_public_key()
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
    SdkError::Store(StoreCause(StoreError::Contact(
        ContactError::ContactMalformed,
    )))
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
    let held = verify(
        account,
        &signed(account, 10, &listed(&[(1, k1), (2, large)])),
        None,
    );
    let fork = signed(account, 21, &listed(&[(1, k1), (2, small)]));
    let joined = verify(account, &fork, Some(&held));
    let newest = verify(account, &fork, None);
    assert_eq!(joined.devices().active_key(id(2)), Some(large));
    (joined, newest, large)
}

#[test]
fn the_state_of_the_joined_list_rebuilds_a_list_that_admits_no_more() {
    let account = alice();
    let (joined, newest, large) = standby_case(&account);
    let state = joined.reload_state(&newest).unwrap();

    // The standby key makes the plain rebuild differ, so the state holds the guard that pins it.
    let guard = state.guard().expect("a guard");
    assert!(guard.pinned().iter().any(|(_, key)| *key == large));
    assert_eq!(ensure_rebuilds(&joined, newest.clone(), &state), Ok(()));
    let rebuilt = reload(newest, &state).unwrap();
    assert!(rebuilt.admits_no_more_than(&joined));
    // The guard pins the larger key: listed in the joined list, standby in the rebuild.
    assert_eq!(
        rebuilt.devices().status(&large),
        Some(DeviceStatus::Standby(id(2)))
    );
}

#[test]
fn a_state_that_lets_the_rebuilt_list_admit_more_is_refused_before_the_write() {
    let account = alice();
    let (joined, newest, _) = standby_case(&account);
    // The state of the newest list as if it were the joined one: the larger key is not pinned, so
    // the rebuilt list lists the smaller key where the joined list holds it as standby.
    let of_newest = newest.reload_state(&newest).unwrap();

    assert_eq!(reload(newest.clone(), &of_newest).map(drop), Ok(()));
    assert_eq!(
        ensure_rebuilds(&joined, newest, &of_newest),
        Err(malformed())
    );
}

#[test]
fn a_list_a_plain_rebuild_gives_back_needs_no_guard() {
    let account = alice();
    let list = verify(
        &account,
        &signed(&account, 10, &listed(&[(1, new_key()), (2, new_key())])),
        None,
    );

    let state = list.reload_state(&list).unwrap();

    assert!(state.guard().is_none());
    assert_eq!(state.revocations().entries(), []);
    assert_eq!(ensure_rebuilds(&list, list.clone(), &state), Ok(()));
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
    let held = verify(account, &signed(account, 10, &devices), None);
    assert_eq!(held.held_entry_count(), MAX_DEVICE_ENTRIES);

    let mut newer = listed(&[(1, k1), (5, device_d), (3, new_device)]);
    newer.revoke(&device_d).unwrap();
    let bytes = signed(account, 21, &newer);
    let joined = verify(account, &bytes, Some(&held));
    assert_eq!(joined.devices().status(&new_device), None);
    (joined, verify(account, &bytes, None), k1)
}

#[test]
fn a_plain_rebuild_over_the_cap_needs_a_guard() {
    let account = alice();
    let (joined, newest, k1) = list_at_the_cap(&account);
    let state = joined.reload_state(&newest).unwrap();

    // The plain rebuild does not fit: the newest list's own entries and the stored revoked keys
    // pass the cap.
    let plain = with_deleted_contact_revocations(newest.clone(), state.revocations());
    assert_eq!(
        plain.err(),
        Some(SdkError::PeerRecord(RecordCause(
            RecordError::DeviceListFull
        )))
    );

    let guard = state.guard().expect("the plain rebuild does not fit");
    assert_eq!(guard.allowed(), &[(id(1), k1)]);
    assert_eq!(guard.pinned(), []);
    assert_eq!(ensure_rebuilds(&joined, newest, &state), Ok(()));
}
