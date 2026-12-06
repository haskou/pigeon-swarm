// SPDX-License-Identifier: AGPL-3.0-only
//! The stored revoked set: trusted on load, bounded by the entry cap, and never
//! written in a form that does not read back.

use pigeon_crypto::identity_records::device_list::DeviceStatus;
use pigeon_store::{
    contacts::{self, MAX_REVOKED_KEYS, RevokedKey},
    error::{ContactError, StoreError},
};

use super::{
    super::{Disk, PUBLIC, Person, alice, damage_stored_record, fixture::device, held, not_newer},
    Story, stored_set,
};
use crate::error::{SdkError, StoreCause};

// The stored set is trusted on load, and only the profile writes it.

#[test]
fn a_key_added_to_the_stored_set_is_revoked_on_load_and_nothing_else_changes() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    let accepted = story.accept(&profile, &story.listing_v6).unwrap();
    let added = pigeon_crypto::mothers::device_auth_public_key();
    let plain = accepted.to_record().unwrap();
    // Someone with write access to the database adds one key, with the
    // `added_at` the rebuild gives a key that no list carries (above every
    // floor), so the record is one this build could write.
    let tampered = plain
        .clone()
        .with_revoked_keys(vec![(device(3), added)])
        .unwrap()
        .with_checkpoint(0, 0, vec![(added, u64::MAX)])
        .unwrap();
    contacts::replace(
        &profile.database,
        &story.alice.account_id(),
        Some(&plain),
        &tampered,
    )
    .unwrap();
    drop(profile);

    let contact = story.contact(&disk.open());

    assert_eq!(
        contact.device_list_crypto().devices().status(&added),
        Some(DeviceStatus::Revoked(device(3)))
    );
    assert_eq!(contact.device_list_crypto().version(), 6);
    assert!(
        contact
            .device_list_crypto()
            .active_device(device(1))
            .is_some()
    );
    assert!(!story.is_revoked_in(&contact));
}

#[test]
fn a_stored_set_with_a_key_that_is_not_canonical_does_not_load() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    // The record ends with the one entry (device id, the 33-byte key, its
    // 8-byte `added_at`) and the guard byte.
    damage_stored_record(&profile, |record| {
        let type_byte_at = record.len() - 1 - 8 - 33;
        record[type_byte_at] = 0;
    });
    drop(profile);

    let loaded = disk.open().contact_crypto(&story.alice.account_id());

    assert_eq!(
        loaded.err(),
        Some(SdkError::Store(StoreCause(StoreError::Contact(
            ContactError::ContactMalformed
        ))))
    );
}

/// The store cap is the tombstone cap of a `DeviceList` (ADR 0011 section 2.6),
/// so a verified list can never carry a set the store refuses.
#[test]
fn the_store_cap_for_revoked_keys_is_the_device_entry_cap() {
    assert_eq!(
        MAX_REVOKED_KEYS,
        pigeon_proto::identity_records::MAX_DEVICE_ENTRIES
    );
}

/// A genuine list of `version`: device 1 and `count` revoked keys, all under
/// device id 2 (a revoked holder frees the id, so one id serves them all).
pub(super) fn revoking_many_keys(
    alice: &Person,
    version: u64,
    count: usize,
) -> (Vec<u8>, Vec<RevokedKey>) {
    let mut devices = alice.first_devices();
    let mut revoked = Vec::new();
    for _ in 0..count {
        let key = pigeon_crypto::mothers::device_auth_public_key();
        devices.add(device(2), key).unwrap();
        devices.revoke(&key).unwrap();
        revoked.push((device(2), key));
    }
    (alice.device_list(version, &devices), revoked)
}

#[test]
fn a_set_at_the_cap_refuses_one_more_key_whole_and_no_held_key_is_lost() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &main)
        .unwrap();
    // Device 1 and 1023 revoked keys: the list holds MAX_REVOKED_KEYS entries.
    let (filling, revoked) = revoking_many_keys(&alice, 10, MAX_REVOKED_KEYS - 1);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &filling)
        .unwrap();
    let (one_more, _) = revoking_many_keys(&alice, 11, 1);

    let over = profile.accept_contact_crypto(&alice.account_id(), &doc, &one_more);

    assert_eq!(over.err(), Some(not_newer(11, 20)));
    drop(profile);
    let reopened = disk.open();
    let mut kept = stored_set(&reopened, &alice);
    kept.sort_by_key(|(_, key)| key.serialize());
    let mut expected = revoked;
    expected.sort_by_key(|(_, key)| key.serialize());
    assert_eq!(kept, expected);
    let contact = held(&reopened, &alice);
    for (device_id, key) in &expected {
        assert_eq!(
            contact.device_list_crypto().devices().status(key),
            Some(DeviceStatus::Revoked(*device_id))
        );
    }
}

#[test]
fn a_newer_list_that_does_not_fit_beside_the_revoked_set_is_stored_with_its_revocations_and_without_its_devices()
 {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &main)
        .unwrap();
    // The joined list now holds device 1 and 1023 revoked keys: the entry cap.
    let (filling, revoked) = revoking_many_keys(&alice, 10, MAX_REVOKED_KEYS - 1);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &filling)
        .unwrap();
    // Version 21 lists device 1 and a new device 3. The join at the cap keeps
    // the held entries and takes no listed key from it, and the stored record
    // would be these two entries plus 1023 revoked keys, past the cap: so the
    // record carries a reload guard that keeps device 3 out and the revoked
    // keys in (ADR 0011 section 2.6, merge list, point 5).
    let device_three = pigeon_crypto::mothers::device_auth_public_key();
    let mut with_device_three = alice.first_devices();
    with_device_three.add(device(3), device_three).unwrap();
    let newer = alice.device_list(21, &with_device_three);

    let accepted = profile
        .accept_contact_crypto(&alice.account_id(), &doc, &newer)
        .unwrap();

    assert_eq!(accepted.device_list_crypto().version(), 21);
    let same_handle = held(&profile, &alice);
    drop(profile);
    let restarted = held(&disk.open(), &alice);
    for contact in [accepted, same_handle, restarted] {
        assert_eq!(contact.device_list_crypto().version(), 21);
        assert!(
            contact
                .device_list_crypto()
                .active_device(device(3))
                .is_none()
        );
        assert!(
            contact
                .device_list_crypto()
                .active_device(device(1))
                .is_some()
        );
        for (device_id, key) in &revoked {
            assert_eq!(
                contact.device_list_crypto().devices().status(key),
                Some(DeviceStatus::Revoked(*device_id))
            );
        }
    }
    let record = contacts::load(&disk.open().database, &alice.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(record.device_list().bytes(), newer);
    assert_eq!(record.revoked_keys().len(), revoked.len());
    assert!(record.reload_guard().is_some());
}
