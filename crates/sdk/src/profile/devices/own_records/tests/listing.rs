// SPDX-License-Identifier: AGPL-3.0-only
//! The unconfirmed mark of a recovery (ADR 0025 2.8.4, the recovery paragraph;
//! card PS-733) in a real profile: a `SQLCipher` file, real signatures. The
//! lists name the profile's own device key, since the mark is about it.

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    error::RecordError,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, VerifiedDeviceList},
    },
    seed::Seed,
};
use pigeon_store::{
    error::{OwnRecordError, StoreError},
    own_records::{self, Observed, OwnRecords},
};

use super::{Disk, Person, RECORD_NAME, alice, held, keep, signed};
use crate::{
    error::SdkError,
    identity::DeviceIdentity,
    profile::{
        Profile, ProfileError,
        devices::own_records::{Standing, standing_of},
    },
};

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// The key of the profile itself: the one the mark is about.
fn own_key(profile: &Profile) -> DeviceAuthPublicKey {
    profile.device().auth_key().public_key().unwrap()
}

/// The set of these entries (id, key, revoked). Two keys under one id come from
/// two devices linked concurrently, so each entry is its own set and the sets
/// are joined, as lists of different devices are.
fn set_of(entries: &[(u8, DeviceAuthPublicKey, bool)]) -> DeviceSet {
    let mut devices = DeviceSet::new();
    for (device, key, revoked) in entries {
        let mut single = DeviceSet::new();
        single.add(id(*device), *key).unwrap();
        if *revoked {
            single.revoke(key).unwrap();
        }
        devices = devices.merge(&single).unwrap();
    }
    devices
}

/// A `DeviceList` of `person` at `version` with these entries
/// (id, key, revoked).
fn list_of(person: &Person, version: u64, entries: &[(u8, DeviceAuthPublicKey, bool)]) -> Vec<u8> {
    let devices = set_of(entries);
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

/// The list verified as a node would serve it to the account.
fn served(person: &Person, profile: &Profile, bytes: &[u8]) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(bytes, held(profile, person).identity_doc().keys(), None).unwrap()
}

/// `bytes` as a node serves them, for the confirmation of the listing.
fn served_own(person: &Person, profile: &Profile, bytes: &[u8]) -> VerifiedOwnList {
    VerifiedOwnList::verify(bytes.to_vec(), held(profile, person).identity_doc().keys()).unwrap()
}

/// Confirms the listing of `profile` on `bytes` as served.
fn confirm(person: &Person, profile: &Profile, bytes: &[u8]) -> Result<(), SdkError> {
    let keys = held(profile, person).identity_doc().keys().clone();
    profile.confirm_listing(
        &person.account_id(),
        &keys,
        &served_own(person, profile, bytes),
    )
}

/// A profile that kept, with the mark, a list that lists its own key under the
/// id it holds (id 1).
fn marked() -> (Disk, Profile, Person) {
    let (disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let list = list_of(&alice, 2, &[(1, own_key(&profile), false)]);
    profile
        .keep_first_unconfirmed_records(&alice.account_id(), &alice.identity_doc(1), &list)
        .unwrap();
    (disk, profile, alice)
}

#[test]
fn the_first_unconfirmed_keep_stores_the_mark_with_the_list_and_it_survives_a_restart() {
    let (disk, profile, alice) = marked();
    assert!(profile.listing_unconfirmed().unwrap());
    assert!(profile.has_kept_records().unwrap());
    assert_eq!(held(&profile, &alice).device_list().version(), 2);
    drop(profile);

    let restarted = disk.open_unconfirmed();

    assert!(restarted.listing_unconfirmed().unwrap());
    assert_eq!(held(&restarted, &alice).device_list().version(), 2);
}

#[test]
fn a_profile_that_kept_nothing_has_no_mark_and_no_kept_records() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);

    assert!(!profile.listing_unconfirmed().unwrap());
    assert!(!profile.has_kept_records().unwrap());
}

#[test]
fn the_first_unconfirmed_keep_is_refused_when_records_are_held_already() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    keep(
        &profile,
        &alice,
        &alice.identity_doc(1),
        &alice.device_list(1),
    )
    .unwrap();

    let result = profile.keep_first_unconfirmed_records(
        &alice.account_id(),
        &alice.identity_doc(1),
        &alice.device_list(2),
    );

    assert_eq!(
        result.err(),
        Some(SdkError::Store(StoreError::OwnRecord(
            OwnRecordError::OwnRecordsChanged
        )))
    );
    assert!(!profile.listing_unconfirmed().unwrap());
}

#[test]
fn a_later_keep_carries_the_mark_and_never_clears_it() {
    let (_disk, profile, alice) = marked();
    let list = list_of(&alice, 3, &[(1, own_key(&profile), false)]);
    let doc = held(&profile, &alice).identity_doc_bytes().to_vec();

    keep(&profile, &alice, &doc, &list).unwrap();

    assert!(profile.listing_unconfirmed().unwrap());
    assert_eq!(held(&profile, &alice).device_list().version(), 3);
}

#[test]
fn a_profile_with_the_mark_does_not_open_as_an_identity() {
    let (disk, profile, alice) = marked();
    drop(profile);

    let by_open_or_create =
        Profile::open_or_create(&disk.path, super::PASSWORD.as_bytes(), super::ALICE_SEED);
    let by_device_id = Profile::open_or_create_as_device(
        &disk.path,
        super::PASSWORD.as_bytes(),
        super::ALICE_SEED,
        id(1),
    );
    let by_open_existing = Profile::open(&disk.path, super::PASSWORD.as_bytes());

    for refused in [by_open_or_create, by_device_id, by_open_existing] {
        assert!(matches!(refused, Err(ProfileError::ListingUnconfirmed)));
    }
    // The recovery that made it opens it, and an identity is still refused.
    let profile = disk.open_unconfirmed();
    let account = Account::for_device(
        Seed::from_provisioning(super::ALICE_SEED).unwrap(),
        profile.device_id(),
        profile.device().registration_id(),
    );
    assert!(matches!(
        DeviceIdentity::from_parts(account, profile),
        Err(ProfileError::ListingUnconfirmed)
    ));
    let _ = alice;
}

#[test]
fn a_profile_whose_mark_was_cleared_opens_as_an_identity_again() {
    let (disk, profile, alice) = marked();
    let list = list_of(&alice, 2, &[(1, own_key(&profile), false)]);
    confirm(&alice, &profile, &list).unwrap();
    drop(profile);

    let reopened = disk.open();

    assert!(!reopened.listing_unconfirmed().unwrap());
}

#[test]
fn confirming_on_a_served_list_below_the_kept_version_clears_the_mark_and_keeps_the_version() {
    let (_disk, profile, alice) = marked();
    // The node serves v1, below the kept v2, and lists the key.
    let below = list_of(&alice, 1, &[(1, own_key(&profile), false)]);

    confirm(&alice, &profile, &below).unwrap();

    assert!(!profile.listing_unconfirmed().unwrap());
    assert_eq!(held(&profile, &alice).device_list().version(), 2);
}

#[test]
fn a_served_list_that_does_not_list_the_key_alone_does_not_confirm() {
    let (_disk, profile, alice) = marked();
    let mine = own_key(&profile);
    let (smaller, larger) = ordered_around(&mine);
    for (name, entries) in [
        ("absent", vec![(1, key(), false)]),
        ("revoked", vec![(1, mine, true)]),
        ("another id", vec![(2, mine, false)]),
        (
            "a smaller key on standby beside it",
            vec![(1, mine, false), (1, smaller, false)],
        ),
        (
            "a larger key that holds the id",
            vec![(1, mine, false), (1, larger, false)],
        ),
    ] {
        let list = list_of(&alice, 3, &entries);

        let result = confirm(&alice, &profile, &list);

        assert_eq!(
            result.err(),
            Some(SdkError::OwnRecordInvalid(RecordError::UnknownDevice)),
            "{name}"
        );
        assert!(profile.listing_unconfirmed().unwrap(), "{name}");
    }
}

#[test]
fn a_kept_list_that_revokes_the_key_stops_a_served_list_that_still_lists_it_from_confirming() {
    // A giving up kept its revoking list v3 and the node never stored it: the
    // node still serves v2, which lists the key alone. Confirming on that
    // would undo the giving up (ADR 0025 2.8.4, point 2, case 2).
    let (_disk, profile, alice) = marked();
    let mine = own_key(&profile);
    let revoking = list_of(&alice, 3, &[(1, mine, true)]);
    let doc = held(&profile, &alice).identity_doc_bytes().to_vec();
    keep(&profile, &alice, &doc, &revoking).unwrap();
    let listing = list_of(&alice, 2, &[(1, mine, false)]);
    let served = served(&alice, &profile, &listing);

    assert!(
        !profile
            .listing_confirmable(&alice.account_id(), &served)
            .unwrap()
    );
    let result = confirm(&alice, &profile, &listing);

    assert_eq!(
        result.err(),
        Some(SdkError::OwnRecordInvalid(RecordError::UnknownDevice))
    );
    assert!(profile.listing_unconfirmed().unwrap());
}

#[test]
fn a_kept_list_that_lists_the_key_alone_lets_a_served_list_confirm() {
    let (_disk, profile, alice) = marked();
    let mine = own_key(&profile);
    let listing = list_of(&alice, 2, &[(1, mine, false)]);

    assert!(
        profile
            .listing_confirmable(&alice.account_id(), &served(&alice, &profile, &listing))
            .unwrap()
    );
}

/// The order inside `confirm_listing` (ADR 0027 section 2.2): the served list
/// is observed after the baseline is written, so a key the served list carries
/// beyond the kept list raises its notice. Observed before the baseline, it
/// would meet a profile with no anchor and teach nothing.
#[test]
fn confirming_a_listing_on_a_served_list_with_evidence_raises_the_notice() {
    let (_disk, profile, alice) = marked();
    let mine = own_key(&profile);
    let added = key();
    let served = list_of(&alice, 3, &[(1, mine, false), (2, added, false)]);

    confirm(&alice, &profile, &served).unwrap();

    assert!(!profile.listing_unconfirmed().unwrap());
    let pending = profile.pending_own_device_notices().unwrap();
    assert!(
        pending
            .iter()
            .any(|stored| stored.notice().key() == Some((id(2), added))),
        "the key the served list added raised its notice: {pending:?}"
    );
}

/// A key smaller and a key larger than `around`, in byte order.
fn ordered_around(around: &DeviceAuthPublicKey) -> (DeviceAuthPublicKey, DeviceAuthPublicKey) {
    let smaller = loop {
        let candidate = key();
        if candidate.serialize() < around.serialize() {
            break candidate;
        }
    };
    let larger = loop {
        let candidate = key();
        if candidate.serialize() > around.serialize() {
            break candidate;
        }
    };
    (smaller, larger)
}

#[test]
fn the_standing_of_a_key_tells_revoked_shared_absent_and_alone_apart() {
    let mine = key();
    let (smaller, larger) = ordered_around(&mine);
    let standing =
        |entries: &[(u8, DeviceAuthPublicKey, bool)]| standing_of(&set_of(entries), id(2), &mine);

    assert_eq!(standing(&[(2, mine, false)]), Standing::Alone);
    assert_eq!(standing(&[(2, mine, true)]), Standing::Revoked);
    assert_eq!(standing(&[(1, key(), false)]), Standing::Absent);
    // Listed, but under another id than the device's: not listed as this device.
    assert_eq!(standing(&[(3, mine, false)]), Standing::Absent);
    assert_eq!(
        standing(&[(2, mine, false), (2, smaller, false)]),
        Standing::Shared
    );
    assert_eq!(
        standing(&[(2, mine, false), (2, larger, false)]),
        Standing::Shared
    );
    // A revoked key beside it shares nothing.
    assert_eq!(
        standing(&[(2, mine, false), (2, larger, true)]),
        Standing::Alone
    );
}

#[test]
fn a_damaged_mark_record_is_refused_at_open_and_not_rewritten() {
    let (disk, profile, alice) = marked();
    drop(profile);
    let stored = {
        let profile = disk.open_unconfirmed();
        profile.database.get(RECORD_NAME).unwrap().unwrap().to_vec()
    };
    assert_eq!(stored[0], 2, "the mark is the format byte 2");
    for damaged_format in [0_u8, 3, 255] {
        let profile = disk.open_unconfirmed();
        let mut edited = stored.clone();
        edited[0] = damaged_format;
        profile.database.put(RECORD_NAME, &edited).unwrap();
        drop(profile);

        let opened =
            { Profile::open_or_create(&disk.path, super::PASSWORD.as_bytes(), super::ALICE_SEED) };

        assert!(
            matches!(
                opened,
                Err(ProfileError::Store(StoreError::OwnRecord(
                    OwnRecordError::OwnRecordsMalformed
                )))
            ),
            "format {damaged_format}"
        );
        let profile = disk.open_unconfirmed();
        assert_eq!(
            profile.database.get(RECORD_NAME).unwrap().unwrap().to_vec(),
            edited,
            "nothing is rewritten over it"
        );
        assert_eq!(
            profile.listing_unconfirmed().err(),
            Some(SdkError::Store(StoreError::OwnRecord(
                OwnRecordError::OwnRecordsMalformed
            )))
        );
        profile.database.put(RECORD_NAME, &stored).unwrap();
    }
    let _ = alice;
}

#[test]
fn an_unmarked_record_from_before_the_mark_still_opens() {
    let (disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    keep(
        &profile,
        &alice,
        &alice.identity_doc(1),
        &alice.device_list(1),
    )
    .unwrap();
    assert_eq!(
        profile.database.get(RECORD_NAME).unwrap().unwrap()[0],
        1,
        "the format byte every record written before the mark holds"
    );
    drop(profile);

    let reopened = disk.open();

    assert!(!reopened.listing_unconfirmed().unwrap());
}

#[test]
fn a_marked_record_planted_over_a_confirmed_one_is_a_store_level_change_the_swap_refuses() {
    let (_disk, profile) = Disk::new(super::ALICE_SEED);
    let alice = alice();
    let (doc, list) = (alice.identity_doc(1), alice.device_list(1));
    keep(&profile, &alice, &doc, &list).unwrap();
    let confirmed = own_records::load(&profile.database).unwrap().unwrap();

    let result = own_records::replace(
        &profile.database,
        Some(&confirmed),
        &OwnRecords::new(signed(1, &doc), signed(1, &list)).with_unconfirmed_listing(),
        Observed::NoBaseline,
    );

    assert_eq!(
        result.err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer))
    );
    assert!(!profile.listing_unconfirmed().unwrap());
}

#[test]
fn the_next_list_after_a_confirmation_below_the_kept_version_is_above_the_kept_version() {
    let (_disk, profile, alice) = marked();
    let below_bytes = list_of(&alice, 1, &[(1, own_key(&profile), false)]);
    let below = served_own(&alice, &profile, &below_bytes);
    confirm(&alice, &profile, &below_bytes).unwrap();

    let base = profile
        .next_list_base(&alice.account_id(), &[&below], None)
        .unwrap();

    assert_eq!(
        base.version_floor(),
        2,
        "the kept version, not the served one"
    );
}
