// SPDX-License-Identifier: AGPL-3.0-only
//! The one holder rule of the own account (`Profile::own_holder_in`, and
//! `Profile::own_holder` as its call on the kept list) in a real profile: a
//! `SQLCipher` file, lists really signed and verified.

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
};

use super::{Disk, Person, alice, held, keep};
use crate::profile::Profile;

const SIBLING_ID: u8 = 2;

fn sibling_key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

fn id(device_id: u8) -> DeviceId {
    DeviceId::new(device_id).unwrap()
}

/// What a list says of the sibling under `SIBLING_ID`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SiblingStanding {
    Active,
    Revoked,
}

/// A `DeviceList` of `person` at `version`: the first device and the sibling under `SIBLING_ID`
/// as `standing` says.
fn list_with_sibling(
    person: &Person,
    version: u64,
    sibling: &DeviceAuthPublicKey,
    standing: SiblingStanding,
) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    devices
        .add(
            person.account.device_id(),
            person.device_key.public_key().unwrap(),
        )
        .unwrap();
    devices.add(id(SIBLING_ID), *sibling).unwrap();
    if standing == SiblingStanding::Revoked {
        devices.revoke(sibling).unwrap();
    }
    crate::test_support::signing::device_list(
        &RecordSigner::new(
            &person.account.identity().unwrap(),
            &person.account.identity_pq().unwrap(),
        )
        .unwrap(),
        version,
        &devices,
    )
    .unwrap()
}

/// The list verified as a node would serve it to this account.
fn served(profile: &Profile, person: &Person, bytes: Vec<u8>) -> VerifiedOwnList {
    let kept = held(profile, person);
    VerifiedOwnList::verify(bytes, kept.identity_doc_crypto().keys()).unwrap()
}

/// A profile that kept only the first device of `person` at version 1.
fn profile_keeping_the_first_device(person: &Person) -> (Disk, Profile) {
    let (disk, profile) = Disk::new(super::ALICE_SEED);
    keep(
        &profile,
        person,
        &person.identity_doc(1),
        &person.device_list(1),
    )
    .unwrap();
    (disk, profile)
}

#[test]
fn the_holder_in_a_served_list_is_the_active_holder_of_the_id_in_that_list() {
    let person = alice();
    let (_disk, profile) = profile_keeping_the_first_device(&person);
    let sibling = sibling_key();
    let list = served(
        &profile,
        &person,
        list_with_sibling(&person, 2, &sibling, SiblingStanding::Active),
    );

    let holder = profile.own_holder_in(list.list(), id(SIBLING_ID)).unwrap();

    assert_eq!(holder.map(|holder| *holder.key()), Some(sibling));
}

#[test]
fn an_id_the_given_list_gives_no_active_holder_has_none() {
    let person = alice();
    let (_disk, profile) = profile_keeping_the_first_device(&person);
    let sibling = sibling_key();
    let list = served(
        &profile,
        &person,
        list_with_sibling(&person, 2, &sibling, SiblingStanding::Revoked),
    );

    assert!(
        profile
            .own_holder_in(list.list(), id(SIBLING_ID))
            .unwrap()
            .is_none(),
        "a revoked entry is no active holder"
    );
    assert!(
        profile.own_holder_in(list.list(), id(9)).unwrap().is_none(),
        "an id the list does not name has no holder"
    );
}

#[test]
fn a_key_the_kept_list_revoked_is_no_holder_even_when_the_given_list_lists_it_active() {
    let person = alice();
    let (_disk, profile) = profile_keeping_the_first_device(&person);
    let sibling = sibling_key();
    keep(
        &profile,
        &person,
        &person.identity_doc(2),
        &list_with_sibling(&person, 2, &sibling, SiblingStanding::Revoked),
    )
    .unwrap();
    let stale = served(
        &profile,
        &person,
        list_with_sibling(&person, 3, &sibling, SiblingStanding::Active),
    );

    let holder = profile.own_holder_in(stale.list(), id(SIBLING_ID)).unwrap();

    assert!(holder.is_none(), "the kept tombstone denies the key");
}

#[test]
fn the_holder_of_the_kept_list_is_the_holder_in_the_kept_list() {
    let person = alice();
    let (_disk, profile) = profile_keeping_the_first_device(&person);
    let kept = held(&profile, &person);
    let first_id = person.account.device_id();

    let by_kept = profile.own_holder(first_id).unwrap();
    let by_list = profile
        .own_holder_in(kept.device_list_crypto(), first_id)
        .unwrap();

    assert!(by_kept.is_some());
    assert_eq!(by_kept, by_list);
    assert!(
        profile.own_holder(id(SIBLING_ID)).unwrap().is_none(),
        "the kept list names no sibling"
    );
}
