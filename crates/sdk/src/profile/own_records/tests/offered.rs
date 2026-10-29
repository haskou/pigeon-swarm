// SPDX-License-Identifier: AGPL-3.0-only
//! The record of the offered keys and the base of the next own `DeviceList`
//! (ADR 0025 A9, "The record of K"; card PS-710) in a real profile: a
//! `SQLCipher` file, real signatures, a restart is the file opened again.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
    },
};
use pigeon_store::{
    error::StoreError,
    offered_keys::{self, OfferedKeys},
};

use super::{Disk, Person, alice, held, keep};
use crate::error::SdkError;

const RECORD_NAME: &str = "own.offered_keys.v1";

fn device_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate().unwrap().public_key().unwrap()
}

fn device_id(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

/// A `DeviceList` of `person` at `version`: the first device and `others`
/// (id, key, revoked).
fn list_of(person: &Person, version: u64, others: &[(u8, &DeviceAuthPublicKey, bool)]) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    devices
        .add(
            person.account.device_id(),
            person.device_key.public_key().unwrap(),
        )
        .unwrap();
    for (id, key, revoked) in others {
        devices.add(device_id(*id), **key).unwrap();
        if *revoked {
            devices.revoke(key).unwrap();
        }
    }
    RecordSigner::new(
        &person.account.identity().unwrap(),
        &person.account.identity_pq().unwrap(),
    )
    .unwrap()
    .device_list(version, &devices)
    .unwrap()
}

/// The list verified as a node would serve it to this account.
fn verified(
    profile: &crate::profile::Profile,
    person: &Person,
    bytes: &[u8],
) -> VerifiedDeviceList {
    let kept = held(profile, person);
    VerifiedDeviceList::verify(bytes, kept.identity_doc().keys(), None).unwrap()
}

fn offered(profile: &crate::profile::Profile) -> OfferedKeys {
    profile.offered_keys().unwrap()
}

fn keep_offering(
    profile: &crate::profile::Profile,
    person: &Person,
    doc: &[u8],
    list: &[u8],
    key: &DeviceAuthPublicKey,
) -> Result<(), SdkError> {
    profile.keep_offered_records(&person.account_id(), doc, list, key)
}

#[test]
fn a_profile_that_offered_nothing_has_no_offered_keys() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    assert!(offered(&profile).is_empty());
}

#[test]
fn keeping_a_list_that_offers_a_key_records_the_key_and_it_survives_a_restart() {
    let (disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let key = device_key();

    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 2, &[(2, &key, false)]),
        &key,
    )
    .unwrap();

    assert!(offered(&profile).contains(&key));
    let restarted = disk.open();
    assert!(offered(&restarted).contains(&key), "the file keeps it");
    assert_eq!(held(&restarted, &alice).device_list().version(), 2);
}

#[test]
fn the_key_is_recorded_with_the_list_in_one_step_or_neither_is() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    let first = alice.device_list(1);
    keep(&profile, &alice, &doc, &first).unwrap();
    let key = device_key();

    // A list at the kept version is a fork: the keep is refused, and the key
    // must not be recorded for a list that was not kept.
    let fork = list_of(&alice, 1, &[(2, &key, false)]);
    let result = keep_offering(&profile, &alice, &doc, &fork, &key);

    assert_eq!(
        result.err(),
        Some(SdkError::Store(StoreError::OwnRecordsNotNewer))
    );
    assert!(offered(&profile).is_empty());
    assert_eq!(held(&profile, &alice).device_list_bytes(), first);
}

#[test]
fn a_key_the_list_does_not_name_is_refused_and_nothing_is_written() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    let first = alice.device_list(1);
    keep(&profile, &alice, &doc, &first).unwrap();

    let result = keep_offering(&profile, &alice, &doc, &alice.device_list(2), &device_key());

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordError::UnknownDevice))
    );
    assert!(offered(&profile).is_empty());
    assert_eq!(held(&profile, &alice).device_list_bytes(), first);
}

#[test]
fn offering_a_second_key_keeps_the_first_while_the_list_still_names_it_active() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let (first, second) = (device_key(), device_key());
    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 2, &[(2, &first, false)]),
        &first,
    )
    .unwrap();

    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 3, &[(2, &first, false), (3, &second, false)]),
        &second,
    )
    .unwrap();

    let recorded = offered(&profile);
    assert!(recorded.contains(&first) && recorded.contains(&second));
    assert_eq!(
        recorded.len(),
        2,
        "a set: both failed linkings are remembered"
    );
}

#[test]
fn a_kept_list_that_revokes_a_key_clears_that_key_and_only_that_key() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let (first, second) = (device_key(), device_key());
    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 2, &[(2, &first, false)]),
        &first,
    )
    .unwrap();
    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 3, &[(2, &first, false), (3, &second, false)]),
        &second,
    )
    .unwrap();

    // v4 revokes the first key and offers nothing.
    keep(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 4, &[(2, &first, true), (3, &second, false)]),
    )
    .unwrap();

    let recorded = offered(&profile);
    assert!(!recorded.contains(&first), "revoked by a kept list");
    assert!(recorded.contains(&second), "still unsettled");
}

#[test]
fn keeping_the_list_that_offers_a_key_and_revokes_an_earlier_one_swaps_them() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let (first, second) = (device_key(), device_key());
    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 2, &[(2, &first, false)]),
        &first,
    )
    .unwrap();

    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 3, &[(2, &first, true), (3, &second, false)]),
        &second,
    )
    .unwrap();

    let recorded = offered(&profile);
    assert_eq!(recorded.keys().copied().collect::<Vec<_>>(), vec![second]);
}

#[test]
fn the_base_revokes_every_offered_key_and_rises_above_the_highest_version() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let (first, second) = (device_key(), device_key());
    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 2, &[(2, &first, false)]),
        &first,
    )
    .unwrap();
    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 3, &[(2, &first, false), (3, &second, false)]),
        &second,
    )
    .unwrap();
    let fetched = verified(&profile, &alice, &list_of(&alice, 9, &[]));

    let base = profile
        .next_list_base(&alice.account_id(), &[&fetched])
        .unwrap();

    assert_eq!(base.version_floor, 9, "the fetched list is the highest");
    assert_eq!(
        base.devices.status(&first),
        Some(DeviceStatus::Revoked(device_id(2)))
    );
    assert_eq!(
        base.devices.status(&second),
        Some(DeviceStatus::Revoked(device_id(3)))
    );
    assert!(matches!(
        base.devices.status(&alice.device_key.public_key().unwrap()),
        Some(DeviceStatus::Active(_))
    ));
}

#[test]
fn the_base_floor_is_the_highest_of_the_kept_held_and_fetched_lists() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let key = device_key();
    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 5, &[(2, &key, false)]),
        &key,
    )
    .unwrap();
    let low = verified(&profile, &alice, &list_of(&alice, 2, &[]));
    let high = verified(&profile, &alice, &list_of(&alice, 8, &[]));
    let id = alice.account_id();

    let floor =
        |lists: &[&VerifiedDeviceList]| profile.next_list_base(&id, lists).unwrap().version_floor;

    assert_eq!(floor(&[]), 5, "kept");
    assert_eq!(floor(&[&low, &low]), 5, "kept above held and fetched");
    assert_eq!(floor(&[&high, &low]), 8, "fetched");
    assert_eq!(floor(&[&low, &high]), 8, "held");
}

#[test]
fn a_join_with_a_list_that_lacks_the_key_does_not_drop_the_key_or_its_tombstone() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let key = device_key();
    keep_offering(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 2, &[(2, &key, false)]),
        &key,
    )
    .unwrap();
    let without_key = verified(&profile, &alice, &list_of(&alice, 7, &[]));

    let base = profile
        .next_list_base(&alice.account_id(), &[&without_key])
        .unwrap();

    assert_eq!(
        base.devices.status(&key),
        Some(DeviceStatus::Revoked(device_id(2)))
    );
}

#[test]
fn without_offered_keys_the_base_is_the_join_of_the_lists_and_revokes_nothing() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let sibling = device_key();
    let fetched = verified(
        &profile,
        &alice,
        &list_of(&alice, 4, &[(2, &sibling, false)]),
    );

    let base = profile
        .next_list_base(&alice.account_id(), &[&fetched])
        .unwrap();

    assert_eq!(base.version_floor, 4);
    assert_eq!(
        base.devices.status(&sibling),
        Some(DeviceStatus::Active(device_id(2)))
    );
    assert_eq!(base.devices.revoked().len(), 0);
}

#[test]
fn an_offered_key_that_no_list_names_stops_the_base() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let stranger = device_key();
    offered_keys::replace(
        &profile.database,
        None,
        &OfferedKeys::new().with(stranger).unwrap(),
    )
    .unwrap();

    let result = profile.next_list_base(&alice.account_id(), &[]);

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordError::UnknownDevice))
    );
}

#[test]
fn a_damaged_record_of_offered_keys_stops_the_base_and_the_keep_and_is_not_rewritten() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let key = device_key();
    offered_keys::replace(
        &profile.database,
        None,
        &OfferedKeys::new().with(key).unwrap(),
    )
    .unwrap();
    let good = profile.database.get(RECORD_NAME).unwrap().unwrap().to_vec();
    let mut wrong_format = good.clone();
    wrong_format[0] = 2;
    let mut count_too_big = good.clone();
    count_too_big[2] = 2;
    let mut not_a_key = good.clone();
    not_a_key[3] = 0xFF;
    let mut trailing = good.clone();
    trailing.push(0);
    let shapes: [(&str, Vec<u8>); 5] = [
        ("empty", Vec::new()),
        ("wrong format", wrong_format),
        ("count above the bytes", count_too_big),
        ("not a canonical key", not_a_key),
        ("trailing byte", trailing),
    ];
    for (name, bytes) in shapes {
        profile.database.put(RECORD_NAME, &bytes).unwrap();
        let malformed = Some(SdkError::Store(StoreError::OfferedKeysMalformed));

        assert_eq!(profile.offered_keys().err(), malformed, "{name}: load");
        assert_eq!(
            profile.next_list_base(&alice.account_id(), &[]).err(),
            malformed,
            "{name}: base"
        );
        let next = list_of(&alice, 2, &[(2, &key, false)]);
        assert_eq!(
            keep_offering(&profile, &alice, &doc, &next, &key).err(),
            malformed,
            "{name}: keep"
        );
        assert_eq!(
            held(&profile, &alice).device_list().version(),
            1,
            "{name}: the list was not kept"
        );
        assert_eq!(
            profile.database.get(RECORD_NAME).unwrap().unwrap().to_vec(),
            bytes,
            "{name}: not rewritten"
        );
    }
}

#[test]
fn forgetting_a_key_removes_it_alone_and_forgetting_an_unknown_key_changes_nothing() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let (first, second) = (device_key(), device_key());
    profile.forget_offered_key(&first).unwrap();
    assert!(profile.database.get(RECORD_NAME).unwrap().is_none());
    offered_keys::replace(
        &profile.database,
        None,
        &OfferedKeys::new()
            .with(first)
            .unwrap()
            .with(second)
            .unwrap(),
    )
    .unwrap();

    profile.forget_offered_key(&first).unwrap();
    profile.forget_offered_key(&device_key()).unwrap();

    let recorded = offered(&profile);
    assert!(!recorded.contains(&first));
    assert!(recorded.contains(&second));
}

#[test]
fn linking_and_recovery_use_the_one_attempts_constant_of_the_profile() {
    // ADR 0025 LV15: one definition, in `own_records`. A second constant with
    // the same value would drift the day one of them changes.
    for (name, source) in [
        (
            "linking",
            include_str!("../../../linking/existing/step_four/listing.rs"),
        ),
        ("recovery", include_str!("../../../recovery/listing.rs")),
        ("recovery facade", include_str!("../../../recovery.rs")),
    ] {
        assert!(!source.contains("const MAX_LISTING_ATTEMPTS"), "{name}");
        assert!(!source.contains("const MAX_PUBLISH_ATTEMPTS"), "{name}");
    }
    assert!(
        include_str!("../../../recovery/listing.rs").contains("own_records::MAX_LISTING_ATTEMPTS")
    );
    assert!(
        include_str!("../../../linking/existing/step_four/listing.rs")
            .contains("own_records::MAX_LISTING_ATTEMPTS")
    );
}
