// SPDX-License-Identifier: AGPL-3.0-only
//! The public profile records in the `SQLCipher` database: the own profile as signed, kept
//! with the mark that a node accepted it, and the newest verified profile of each contact. The
//! bytes load back after a restart, a higher version replaces them in one compare-and-swap, and
//! other bytes at a held version, a lower version, a stale read or an edited stored value cannot.
//!
//! The database and its keys are real. The record bytes are opaque to the store, which verifies
//! nothing, so the tests use plain bytes; the verification of real profiles is in `pigeon-sdk`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::account::AccountId;
use pigeon_store::contacts::{MAX_SIGNED_RECORD_BYTES, SignedRecord};
use pigeon_store::error::{ContactError, OwnRecordError, StoreError};
use pigeon_store::public_profiles::{
    KeptOwnProfile, load_contact, load_own, replace_contact, replace_own,
};

use crate::shared::Profile;

/// The names the rows are kept under; pinned here so a rename is a visible format change.
const OWN_NAME: &str = "own.profile.v1";
const CONTACT_PREFIX: &str = "contact.profile.v1.";

fn record(version: u64, bytes: &[u8]) -> SignedRecord {
    SignedRecord::new(version, bytes.to_vec()).unwrap()
}

fn unsent(version: u64, bytes: &[u8]) -> KeptOwnProfile {
    KeptOwnProfile::unsent(record(version, bytes))
}

fn account(provisioning: &[u8; 64]) -> AccountId {
    *pigeon_crypto::mothers::Account::of(provisioning)
        .keys()
        .account_id()
}

fn contact() -> AccountId {
    account(pigeon_crypto::mothers::provisioning_a())
}

fn contact_name(account_id: &AccountId) -> String {
    let hex = account_id
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat();
    format!("{CONTACT_PREFIX}{hex}")
}

// ------------------------------------------------------------ the own profile

#[test]
fn a_profile_that_signed_nothing_loads_none() {
    let profile = Profile::new();
    assert!(load_own(&profile.database).unwrap().is_none());
    assert!(
        load_contact(&profile.database, &contact())
            .unwrap()
            .is_none()
    );
}

#[test]
fn the_own_profile_loads_back_exactly_after_a_restart() {
    let mut profile = Profile::new();
    replace_own(&profile.database, None, &unsent(3, b"profile v3")).unwrap();
    profile.restart();
    let kept = load_own(&profile.database).unwrap().expect("kept");
    assert_eq!(kept.record().version(), 3);
    assert_eq!(kept.record().bytes(), b"profile v3");
    assert!(!kept.is_accepted());
}

#[test]
fn a_higher_version_replaces_the_kept_profile_and_a_lower_one_does_not() {
    let profile = Profile::new();
    let first = unsent(2, b"v2");
    replace_own(&profile.database, None, &first).unwrap();
    replace_own(&profile.database, Some(&first), &unsent(3, b"v3")).unwrap();
    let held = load_own(&profile.database).unwrap().unwrap();
    assert_eq!(
        replace_own(&profile.database, Some(&held), &unsent(2, b"v2")).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnProfileNotNewer))
    );
    assert!(load_own(&profile.database).unwrap().unwrap() == held);
}

#[test]
fn other_bytes_at_the_kept_version_are_refused_and_the_first_stay() {
    let profile = Profile::new();
    let first = unsent(1, b"signed once");
    replace_own(&profile.database, None, &first).unwrap();
    assert_eq!(
        replace_own(&profile.database, Some(&first), &unsent(1, b"signed twice")).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnProfileNotNewer))
    );
    assert_eq!(
        load_own(&profile.database)
            .unwrap()
            .unwrap()
            .record()
            .bytes(),
        b"signed once"
    );
}

#[test]
fn the_accepted_mark_is_raised_with_the_same_bytes_and_never_taken_back() {
    let profile = Profile::new();
    let first = unsent(1, b"bytes");
    replace_own(&profile.database, None, &first).unwrap();
    let accepted = first.clone().into_accepted();
    replace_own(&profile.database, Some(&first), &accepted).unwrap();
    assert!(load_own(&profile.database).unwrap().unwrap().is_accepted());
    assert_eq!(
        replace_own(&profile.database, Some(&accepted), &first).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnProfileNotNewer))
    );
    assert!(load_own(&profile.database).unwrap().unwrap().is_accepted());
}

#[test]
fn the_same_bytes_with_the_same_mark_are_kept_again() {
    let profile = Profile::new();
    let first = unsent(1, b"bytes");
    replace_own(&profile.database, None, &first).unwrap();
    replace_own(&profile.database, Some(&first), &first).unwrap();
    assert!(!load_own(&profile.database).unwrap().unwrap().is_accepted());
    let accepted = first.into_accepted();
    replace_own(&profile.database, Some(&unsent(1, b"bytes")), &accepted).unwrap();
    replace_own(&profile.database, Some(&accepted), &accepted).unwrap();
    assert!(load_own(&profile.database).unwrap().unwrap().is_accepted());
}

#[test]
fn a_higher_version_may_come_accepted_as_the_profile_a_node_served() {
    let profile = Profile::new();
    let first = unsent(1, b"v1");
    replace_own(&profile.database, None, &first).unwrap();
    replace_own(
        &profile.database,
        Some(&first),
        &unsent(5, b"served v5").into_accepted(),
    )
    .unwrap();
    let held = load_own(&profile.database).unwrap().unwrap();
    assert_eq!((held.record().version(), held.is_accepted()), (5, true));
}

#[test]
fn an_accepted_profile_takes_the_place_of_an_unsent_one_of_the_same_version_and_not_the_reverse() {
    let profile = Profile::new();
    let ours = unsent(2, b"signed here");
    replace_own(&profile.database, None, &ours).unwrap();
    let served = unsent(2, b"signed on another device").into_accepted();
    replace_own(&profile.database, Some(&ours), &served).unwrap();
    assert_eq!(
        load_own(&profile.database)
            .unwrap()
            .unwrap()
            .record()
            .bytes(),
        b"signed on another device"
    );
    assert_eq!(
        replace_own(&profile.database, Some(&served), &unsent(2, b"signed here")).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnProfileNotNewer))
    );
    let accepted_here = unsent(3, b"v3").into_accepted();
    replace_own(&profile.database, Some(&served), &accepted_here).unwrap();
    assert_eq!(
        replace_own(
            &profile.database,
            Some(&accepted_here),
            &unsent(3, b"v3 again").into_accepted()
        )
        .err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnProfileNotNewer))
    );
}

#[test]
fn a_stale_read_of_the_own_profile_loses_the_swap_and_writes_nothing() {
    let profile = Profile::new();
    let first = unsent(1, b"v1");
    replace_own(&profile.database, None, &first).unwrap();
    // Another handle moves the row on after this one read it.
    let other = profile.second_handle();
    let second = unsent(2, b"v2");
    replace_own(&other, Some(&first), &second).unwrap();
    assert_eq!(
        replace_own(&profile.database, Some(&first), &unsent(3, b"v3")).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnProfileChanged))
    );
    assert_eq!(
        replace_own(&profile.database, None, &unsent(1, b"v1")).err(),
        Some(StoreError::OwnRecord(OwnRecordError::OwnProfileChanged))
    );
    assert!(load_own(&profile.database).unwrap().unwrap() == second);
}

#[test]
fn a_stored_own_profile_that_is_not_what_the_store_writes_is_malformed() {
    let profile = Profile::new();
    replace_own(&profile.database, None, &unsent(1, b"bytes")).unwrap();
    let stored = profile.database.get(OWN_NAME).unwrap().unwrap().to_vec();
    let mut trailing = stored.clone();
    trailing.push(0);
    let mut wrong_format = stored.clone();
    wrong_format[0] = 9;
    let mut over_cap = stored.clone();
    over_cap[9..13].copy_from_slice(
        &u32::try_from(MAX_SIGNED_RECORD_BYTES + 1)
            .unwrap()
            .to_be_bytes(),
    );
    let truncated = stored[..stored.len() - 1].to_vec();
    for edited in [trailing, wrong_format, over_cap, truncated, Vec::new()] {
        profile.database.put(OWN_NAME, &edited).unwrap();
        assert_eq!(
            load_own(&profile.database).err(),
            Some(StoreError::OwnRecord(OwnRecordError::OwnProfileMalformed))
        );
    }
}

#[test]
fn an_empty_or_oversized_signed_record_is_refused_before_it_reaches_a_row() {
    assert!(SignedRecord::new(1, Vec::new()).is_err());
    assert!(SignedRecord::new(1, vec![0; MAX_SIGNED_RECORD_BYTES + 1]).is_err());
    assert!(SignedRecord::new(1, vec![0; MAX_SIGNED_RECORD_BYTES]).is_ok());
}

// ------------------------------------------------------------ the contacts' profiles

#[test]
fn a_contact_profile_loads_back_exactly_after_a_restart() {
    let mut profile = Profile::new();
    replace_contact(&profile.database, &contact(), None, &record(4, b"bob v4")).unwrap();
    profile.restart();
    assert!(
        load_contact(&profile.database, &contact())
            .unwrap()
            .unwrap()
            == record(4, b"bob v4")
    );
}

#[test]
fn each_contact_has_its_own_row() {
    let profile = Profile::new();
    let other = account(pigeon_crypto::mothers::provisioning_b());
    replace_contact(&profile.database, &contact(), None, &record(1, b"a")).unwrap();
    replace_contact(&profile.database, &other, None, &record(7, b"b")).unwrap();
    assert_eq!(
        load_contact(&profile.database, &contact())
            .unwrap()
            .unwrap()
            .bytes(),
        b"a"
    );
    assert_eq!(
        load_contact(&profile.database, &other)
            .unwrap()
            .unwrap()
            .bytes(),
        b"b"
    );
    assert!(
        profile
            .database
            .get(&contact_name(&contact()))
            .unwrap()
            .is_some()
    );
}

#[test]
fn a_contact_profile_is_replaced_only_by_a_higher_version() {
    let profile = Profile::new();
    let first = record(2, b"v2");
    replace_contact(&profile.database, &contact(), None, &first).unwrap();
    for refused in [record(1, b"v1"), record(2, b"other bytes")] {
        assert_eq!(
            replace_contact(&profile.database, &contact(), Some(&first), &refused).err(),
            Some(StoreError::Contact(ContactError::ContactProfileNotNewer))
        );
    }
    replace_contact(&profile.database, &contact(), Some(&first), &first).unwrap();
    let third = record(3, b"v3");
    replace_contact(&profile.database, &contact(), Some(&first), &third).unwrap();
    assert!(
        load_contact(&profile.database, &contact())
            .unwrap()
            .unwrap()
            == third
    );
}

#[test]
fn a_stale_read_of_a_contact_profile_loses_the_swap() {
    let profile = Profile::new();
    let first = record(1, b"v1");
    replace_contact(&profile.database, &contact(), None, &first).unwrap();
    replace_contact(
        &profile.second_handle(),
        &contact(),
        Some(&first),
        &record(2, b"v2"),
    )
    .unwrap();
    assert_eq!(
        replace_contact(
            &profile.database,
            &contact(),
            Some(&first),
            &record(3, b"v3")
        )
        .err(),
        Some(StoreError::Contact(ContactError::ContactProfileChanged))
    );
    assert_eq!(
        replace_contact(&profile.database, &contact(), None, &record(1, b"v1")).err(),
        Some(StoreError::Contact(ContactError::ContactProfileChanged))
    );
}

#[test]
fn a_stored_contact_profile_that_is_not_what_the_store_writes_is_malformed() {
    let profile = Profile::new();
    replace_contact(&profile.database, &contact(), None, &record(1, b"bytes")).unwrap();
    let name = contact_name(&contact());
    let stored = profile.database.get(&name).unwrap().unwrap().to_vec();
    let mut trailing = stored.clone();
    trailing.push(0);
    let mut wrong_format = stored.clone();
    wrong_format[0] = 2;
    for edited in [trailing, wrong_format, stored[..5].to_vec()] {
        profile.database.put(&name, &edited).unwrap();
        assert_eq!(
            load_contact(&profile.database, &contact()).err(),
            Some(StoreError::Contact(ContactError::ContactProfileMalformed))
        );
    }
}
