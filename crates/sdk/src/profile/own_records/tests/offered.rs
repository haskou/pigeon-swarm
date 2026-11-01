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
        device_list::{
            DeviceSet, DeviceStatus, VerifiedDeviceList,
            observation::intended::{IntendedDeviceList, ListIntent},
        },
    },
};
use pigeon_store::{
    contacts::SignedRecord,
    error::StoreError,
    offered_keys::{self, OfferedKeys},
    own_records::{self, Observed, OwnRecords},
};

use super::{Disk, Person, alice, held, keep};
use crate::error::SdkError;

const RECORD_NAME: &str = "own.offered_keys.v1";

fn device_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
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
    crate::test_signing::device_list(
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

/// The list of [`list_of`], signed for linking step A9 with `listed` as the
/// listing it intends and `failure_rule` as the offered keys it revokes (card
/// PS-829).
fn offering_of(
    person: &Person,
    version: u64,
    others: &[(u8, &DeviceAuthPublicKey, bool)],
    listed: &DeviceAuthPublicKey,
    failure_rule: &[DeviceAuthPublicKey],
) -> IntendedDeviceList {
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
    crate::test_signing::device_list_with_intent(
        &RecordSigner::new(
            &person.account.identity().unwrap(),
            &person.account.identity_pq().unwrap(),
        )
        .unwrap(),
        version,
        &devices,
        &ListIntent {
            listed: Some(listed),
            revoked: failure_rule,
        },
    )
    .unwrap()
}

fn keep_offering(
    profile: &crate::profile::Profile,
    person: &Person,
    doc: &[u8],
    list: &IntendedDeviceList,
    key: &DeviceAuthPublicKey,
) -> Result<(), SdkError> {
    profile.keep_offered_records(
        &person.account_id(),
        doc,
        list,
        &crate::linking::OfferedListing::for_test(*key),
    )
}

/// The state of a signer that skipped `next_list_base`: two keys offered and
/// both still active in the kept list v3. The keep itself refuses it (F2, card
/// PS-733), so it is planted through the store, to test what the set and the
/// base do with several keys.
fn plant_two_unsettled_keys(
    profile: &crate::profile::Profile,
    person: &Person,
    doc: &[u8],
    keys: (&DeviceAuthPublicKey, &DeviceAuthPublicKey),
) {
    let before = own_records::load(&profile.database).unwrap().unwrap();
    let list = list_of(person, 3, &[(2, keys.0, false), (3, keys.1, false)]);
    let planted = OwnRecords::new(
        SignedRecord::new(1, doc.to_vec()).unwrap(),
        SignedRecord::new(3, list).unwrap(),
    );
    own_records::replace(
        &profile.database,
        Some(&before),
        &planted,
        Observed::NoBaseline,
    )
    .unwrap();
    let held_set = offered_keys::load(&profile.database).unwrap();
    let both = OfferedKeys::new()
        .with(*keys.0)
        .unwrap()
        .with(*keys.1)
        .unwrap();
    offered_keys::replace(&profile.database, held_set.as_ref(), &both).unwrap();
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
        &offering_of(&alice, 2, &[(2, &key, false)], &key, &[]),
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
    let fork = offering_of(&alice, 1, &[(2, &key, false)], &key, &[]);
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

    let named = device_key();
    let list = offering_of(&alice, 2, &[(2, &named, false)], &named, &[]);
    let result = keep_offering(&profile, &alice, &doc, &list, &device_key());

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordError::UnknownDevice))
    );
    assert!(offered(&profile).is_empty());
    assert_eq!(held(&profile, &alice).device_list_bytes(), first);
}

#[test]
fn a_kept_list_that_revokes_every_offered_key_clears_them_and_one_that_revokes_only_one_is_refused()
{
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let (first, second) = (device_key(), device_key());
    keep_offering(
        &profile,
        &alice,
        &doc,
        &offering_of(&alice, 2, &[(2, &first, false)], &first, &[]),
        &first,
    )
    .unwrap();
    plant_two_unsettled_keys(&profile, &alice, &doc, (&first, &second));

    // v4 revokes the first key only: the second stays active in the kept list,
    // which F2 refuses.
    let only_one = keep(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 4, &[(2, &first, true), (3, &second, false)]),
    );
    assert_eq!(
        only_one.err(),
        Some(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState))
    );
    assert_eq!(offered(&profile).len(), 2, "nothing changed");

    // v4 revokes both and offers nothing.
    keep(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 4, &[(2, &first, true), (3, &second, true)]),
    )
    .unwrap();

    assert!(offered(&profile).is_empty(), "revoked by a kept list");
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
        &offering_of(&alice, 2, &[(2, &first, false)], &first, &[]),
        &first,
    )
    .unwrap();

    keep_offering(
        &profile,
        &alice,
        &doc,
        &offering_of(
            &alice,
            3,
            &[(2, &first, true), (3, &second, false)],
            &second,
            &[first],
        ),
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
        &offering_of(&alice, 2, &[(2, &first, false)], &first, &[]),
        &first,
    )
    .unwrap();
    plant_two_unsettled_keys(&profile, &alice, &doc, (&first, &second));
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
        &offering_of(&alice, 5, &[(2, &key, false)], &key, &[]),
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
        &offering_of(&alice, 2, &[(2, &key, false)], &key, &[]),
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
        let next = offering_of(&alice, 2, &[(2, &key, false)], &key, &[]);
        assert_eq!(
            keep_offering(&profile, &alice, &doc, &next, &key).err(),
            malformed,
            "{name}: keep"
        );
        // Handing out the kept list needs the offered keys too: fail closed.
        assert_eq!(
            profile.published_records(&alice.account_id()).err(),
            malformed,
            "{name}: records"
        );
        assert_eq!(
            own_records::load(&profile.database)
                .unwrap()
                .unwrap()
                .device_list()
                .version(),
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

// SL-PS710 follow-ups F1 and F2 (card PS-733).

#[test]
fn a_kept_list_that_offers_an_unsettled_key_is_flagged_and_a_settled_one_is_not() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    assert!(held(&profile, &alice).is_settled(), "nothing was offered");
    let key = device_key();
    keep_offering(
        &profile,
        &alice,
        &doc,
        &offering_of(&alice, 2, &[(2, &key, false)], &key, &[]),
        &key,
    )
    .unwrap();

    let unsettled = held(&profile, &alice);

    // The kept list lists the key as active: handing it out republishes it.
    assert!(!unsettled.is_settled());
    assert_eq!(unsettled.unsettled_offered_keys(), [key]);
    assert!(matches!(
        unsettled.records_to_hand_out(),
        Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState))
    ));

    // A kept list that revokes the key settles it.
    keep(
        &profile,
        &alice,
        &doc,
        &list_of(&alice, 3, &[(2, &key, true)]),
    )
    .unwrap();
    let settled = held(&profile, &alice);
    assert!(settled.is_settled());
    let (handed_doc, handed_list) = settled.records_to_hand_out().unwrap();
    assert_eq!(handed_doc, settled.identity_doc_bytes());
    assert_eq!(handed_list, settled.device_list_bytes());
}

#[test]
fn a_new_list_that_leaves_an_earlier_offered_key_active_is_refused_and_the_kept_list_stays() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let (first, second) = (device_key(), device_key());
    let kept = offering_of(&alice, 2, &[(2, &first, false)], &first, &[]);
    keep_offering(&profile, &alice, &doc, &kept, &first).unwrap();
    let invalid = Some(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState));

    // A signer that skipped `next_list_base`: the first key stays active, or is
    // not in the list at all (the old holders keep it as active).
    let leaves_it_active = list_of(&alice, 3, &[(2, &first, false)]);
    let drops_it = list_of(&alice, 3, &[(3, &second, false)]);
    let offers_another_beside_it = offering_of(
        &alice,
        3,
        &[(2, &first, false), (3, &second, false)],
        &second,
        &[],
    );

    assert_eq!(
        keep(&profile, &alice, &doc, &leaves_it_active).err(),
        invalid
    );
    assert_eq!(keep(&profile, &alice, &doc, &drops_it).err(), invalid);
    assert_eq!(
        keep_offering(&profile, &alice, &doc, &offers_another_beside_it, &second).err(),
        invalid
    );
    assert_eq!(held(&profile, &alice).device_list_bytes(), kept.bytes());
    assert!(offered(&profile).contains(&first));
    assert!(!offered(&profile).contains(&second));
}

#[test]
fn a_new_list_that_revokes_the_earlier_key_and_offers_another_is_kept() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let doc = alice.identity_doc(1);
    keep(&profile, &alice, &doc, &alice.device_list(1)).unwrap();
    let (first, second) = (device_key(), device_key());
    keep_offering(
        &profile,
        &alice,
        &doc,
        &offering_of(&alice, 2, &[(2, &first, false)], &first, &[]),
        &first,
    )
    .unwrap();

    // The exception is the one key being offered; the earlier one is revoked.
    keep_offering(
        &profile,
        &alice,
        &doc,
        &offering_of(
            &alice,
            3,
            &[(2, &first, true), (3, &second, false)],
            &second,
            &[first],
        ),
        &second,
    )
    .unwrap();

    assert!(!offered(&profile).contains(&first));
    assert!(offered(&profile).contains(&second));
}
