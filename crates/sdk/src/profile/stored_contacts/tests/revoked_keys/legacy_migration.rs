// SPDX-License-Identifier: AGPL-3.0-only
//! A contact stored by PS-449 (format 2: older signed lists) is read as
//! legacy lists, verified and migrated to revoked keys on first read (PS-464).

use pigeon_crypto::identity_pq::PQ_PUBLIC_KEY_LEN;
use pigeon_store::{
    contacts,
    contacts::RevokedKey,
    error::{ContactError, StoreError},
};

use super::{
    super::{Disk, damage_stored_record},
    Story,
};
use crate::{error::SdkError, profile::Profile};

/// What PS-449 wrote for the contact `plain` (format 1 bytes) holding the
/// older lists `lists`: format 2, a count byte after the two lengths, the lists
/// after the two records.
fn legacy_format_two(plain: &[u8], lists: &[&[u8]]) -> Vec<u8> {
    let count_at = 1 + 8 + 8 + PQ_PUBLIC_KEY_LEN + 4 + 4;
    let mut bytes = plain.to_vec();
    bytes[0] = 2;
    bytes.insert(count_at, u8::try_from(lists.len()).unwrap());
    for list in lists {
        bytes.extend_from_slice(&u32::try_from(list.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(list);
    }
    bytes
}

/// Turns the stored contact of Alice, which must be a format 1 record, into
/// the format 2 record PS-449 would have written with `lists`.
fn store_as_legacy(profile: &Profile, lists: &[&[u8]]) {
    damage_stored_record(profile, |record| {
        assert_eq!(record[0], 1);
        *record = legacy_format_two(record, lists);
    });
}

/// The format byte of the only stored contact.
fn stored_format(profile: &Profile) -> u8 {
    let names = profile.database.names_with_prefix("contact.v1.").unwrap();
    profile.database.get(&names[0]).unwrap().unwrap()[0]
}

#[test]
fn a_stored_legacy_stale_list_that_was_edited_does_not_load() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut broken = story.revoking_v4.clone();
    if let Some(last) = broken.last_mut() {
        *last ^= 1;
    }
    store_as_legacy(&profile, &[&broken]);
    drop(profile);

    let loaded = disk.open().contact(&story.alice.account_id());

    assert!(matches!(loaded, Err(SdkError::PeerRecord(_))));
}

#[test]
fn a_stored_legacy_stale_list_that_teaches_nothing_does_not_load() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    // A genuine, older list that revokes nothing: PS-449 never stored one.
    let harmless = story.alice.device_list(2, &story.alice.first_devices());
    store_as_legacy(&profile, &[&harmless]);
    drop(profile);

    let loaded = disk.open().contact(&story.alice.account_id());

    assert_eq!(
        loaded.err(),
        Some(SdkError::Store(StoreError::Contact(
            ContactError::ContactMalformed
        )))
    );
}

#[test]
fn a_contact_written_with_no_revoked_key_loads_with_none() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    drop(profile);
    let reopened = disk.open();

    let contact = story.contact(&reopened);

    assert_eq!(story.stored_set(&reopened), Vec::<RevokedKey>::new());
    assert!(!story.is_revoked_in(&contact));
}

// Migration of a contact stored by PS-449 (format 2)

#[test]
fn a_contact_with_legacy_stale_lists_is_migrated_to_revoked_keys_when_it_is_read() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    store_as_legacy(&profile, &[&story.revoking_v4]);
    drop(profile);
    let reopened = disk.open();

    let contact = story.contact(&reopened);

    assert!(story.is_revoked_in(&contact));
    assert_eq!(contact.device_list().version(), 6);
    assert_eq!(stored_format(&reopened), 3);
    let record = contacts::load(&reopened.database, &story.alice.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(record.legacy_stale_device_lists().len(), 0);
    assert_eq!(record.revoked_keys(), [story.k_entry()]);
    assert_eq!(record.device_list().bytes(), story.listing_v6);
}

#[test]
fn a_migrated_contact_keeps_the_revocation_across_a_restart_and_a_newer_list() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    store_as_legacy(&profile, &[&story.revoking_v4]);
    drop(profile);
    let migrating = disk.open();
    drop(story.contact(&migrating));
    let omitting_v7 = story.alice.device_list(7, &story.alice.first_devices());
    story.accept(&migrating, &omitting_v7).unwrap();
    drop(migrating);

    let restarted = story.contact(&disk.open());

    assert_eq!(restarted.device_list().version(), 7);
    assert!(story.is_revoked_in(&restarted));
}

#[test]
fn accepting_a_record_for_a_contact_with_legacy_stale_lists_migrates_it() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    store_as_legacy(&profile, &[&story.revoking_v4]);
    drop(profile);
    let reopened = disk.open();
    let omitting_v7 = story.alice.device_list(7, &story.alice.first_devices());

    let joined = story.accept(&reopened, &omitting_v7).unwrap();

    assert!(story.is_revoked_in(&joined));
    assert_eq!(stored_format(&reopened), 3);
    assert_eq!(story.stored_set(&reopened), [story.k_entry()]);
}

#[test]
fn a_contact_whose_legacy_lists_do_not_verify_is_not_migrated() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut broken = story.revoking_v4.clone();
    if let Some(last) = broken.last_mut() {
        *last ^= 1;
    }
    store_as_legacy(&profile, &[&broken]);
    drop(profile);
    let reopened = disk.open();

    let loaded = reopened.contact(&story.alice.account_id());

    assert!(matches!(loaded, Err(SdkError::PeerRecord(_))));
    assert_eq!(stored_format(&reopened), 2);
}
