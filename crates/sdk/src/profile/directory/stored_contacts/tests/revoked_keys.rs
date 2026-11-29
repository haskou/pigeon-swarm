// SPDX-License-Identifier: AGPL-3.0-only
//! A revocation learned from an older or forked `DeviceList` and joined in
//! memory (ADR 0011 section 2.6, merge list, points 4 and 6) survives a restart and a newer
//! list that omits it, because the contact keeps a never-shrinking set of
//! revoked keys beside its newest list (PS-449, PS-464). The profile is a real
//! `SQLCipher` file, the account keys and the lists are really signed; a
//! restart is the profile opened again.
//!
//! The story: device 2 (key `K`) was added, then revoked by a list (version 4)
//! that an owner device published; another owner device that never saw that
//! list published version 6 with `K` still listed.

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_records::device_list::{DeviceStatus, VerifiedDeviceList},
};
use pigeon_store::{
    contacts::{self, RevokedKey},
    error::{ContactError, StoreError},
};

use super::{Disk, PUBLIC, Person, alice, fixture::device, held, not_newer};
use crate::{contacts::StoredContact, error::SdkError, profile::Profile};

/// Alice, the key of her second device, and her records: version 1 of the
/// `IdentityDoc` and the lists of the story.
struct Story {
    alice: Person,
    key: DeviceAuthKey,
    doc: Vec<u8>,
    /// Version 4: revokes `K`.
    revoking_v4: Vec<u8>,
    /// Version 6: lists `K` as active, written without seeing version 4.
    listing_v6: Vec<u8>,
}

impl Story {
    fn new() -> Self {
        Self::of(alice())
    }

    /// The story of `alice`: another account (another seed) tells it again in
    /// the same profile.
    fn of(alice: Person) -> Self {
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let doc = alice.identity_doc(1, &[PUBLIC]);
        let revoking_v4 = alice.device_list(4, &super::revoked(&alice, &key));
        let listing_v6 = alice.device_list(6, &alice.two_devices(&key));
        Self {
            alice,
            key,
            doc,
            revoking_v4,
            listing_v6,
        }
    }

    fn accept(&self, profile: &Profile, list: &[u8]) -> Result<StoredContact, SdkError> {
        profile.accept_contact(&self.alice.account_id(), &self.doc, list)
    }

    /// Whether `contact` holds `K` as revoked.
    fn is_revoked_in(&self, contact: &StoredContact) -> bool {
        contact
            .device_list()
            .devices()
            .status(&self.key.public_key().unwrap())
            == Some(DeviceStatus::Revoked(device(2)))
    }

    /// The contact as read from the profile.
    fn contact(&self, profile: &Profile) -> StoredContact {
        held(profile, &self.alice)
    }

    /// The revoked keys the store holds for Alice, as stored.
    fn stored_set(&self, profile: &Profile) -> Vec<RevokedKey> {
        stored_set(profile, &self.alice)
    }

    /// The one entry `K` is stored under.
    fn k_entry(&self) -> RevokedKey {
        (device(2), self.key.public_key().unwrap())
    }
}

/// The revoked keys the store holds for `alice`, as stored.
fn stored_set(profile: &Profile, alice: &Person) -> Vec<RevokedKey> {
    contacts::load(&profile.database, &alice.account_id())
        .unwrap()
        .unwrap()
        .revoked_keys()
        .to_vec()
}

#[test]
fn a_revocation_learned_from_an_older_list_survives_a_restart() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();

    let learned = story.accept(&profile, &story.revoking_v4).unwrap();
    drop(profile);
    let reopened = disk.open();

    assert!(story.is_revoked_in(&learned));
    let contact = story.contact(&reopened);
    assert!(story.is_revoked_in(&contact));
    assert_eq!(contact.device_list().version(), 6);
    assert_eq!(story.stored_set(&reopened), [story.k_entry()]);
    assert!(contact.device_list().active_device(device(2)).is_none());
}

#[test]
fn the_newest_list_and_its_bytes_do_not_change_when_an_older_list_teaches_a_revocation() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();

    let learned = story.accept(&profile, &story.revoking_v4).unwrap();

    assert_eq!(learned.device_list().version(), 6);
    let record = contacts::load(&profile.database, &story.alice.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(record.device_list().bytes(), story.listing_v6);
    assert_eq!(record.device_list().version(), 6);
}

#[test]
fn a_newer_list_that_omits_the_revoked_device_leaves_it_revoked_after_a_restart() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    drop(profile);
    let reopened = disk.open();
    let omitting_v7 = story.alice.device_list(7, &story.alice.first_devices());

    let joined = story.accept(&reopened, &omitting_v7).unwrap();
    drop(reopened);
    let restarted = story.contact(&disk.open());

    assert_eq!(joined.device_list().version(), 7);
    assert!(story.is_revoked_in(&joined));
    assert_eq!(restarted.device_list().version(), 7);
    assert!(story.is_revoked_in(&restarted));
    assert_eq!(
        restarted.device_list().devices().revoked(),
        joined.device_list().devices().revoked()
    );
    assert_eq!(story.stored_set(&disk.open()), [story.k_entry()]);
}

#[test]
fn a_revocation_in_a_list_that_a_newer_list_omits_survives_a_restart() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    // Version 6 itself carries the revocation; version 7 does not.
    let revoking_v6 = story
        .alice
        .device_list(6, &super::revoked(&story.alice, &story.key));
    story.accept(&profile, &revoking_v6).unwrap();
    let omitting_v7 = story.alice.device_list(7, &story.alice.first_devices());

    story.accept(&profile, &omitting_v7).unwrap();
    drop(profile);
    let restarted = story.contact(&disk.open());

    assert!(story.is_revoked_in(&restarted));
    assert_eq!(story.stored_set(&disk.open()), [story.k_entry()]);
}

#[test]
fn a_newer_list_that_carries_the_revocation_leaves_the_key_in_the_set_once() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    let revoking_v7 = story
        .alice
        .device_list(7, &super::revoked(&story.alice, &story.key));

    story.accept(&profile, &revoking_v7).unwrap();
    drop(profile);
    let restarted = story.contact(&disk.open());

    assert_eq!(story.stored_set(&disk.open()), [story.k_entry()]);
    assert!(story.is_revoked_in(&restarted));
}

#[test]
fn the_same_older_list_again_teaches_nothing_and_is_refused() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();

    let again = story.accept(&profile, &story.revoking_v4);

    assert_eq!(again.err(), Some(not_newer(4, 6)));
    assert_eq!(story.stored_set(&profile), [story.k_entry()]);
}

#[test]
fn an_older_list_that_revokes_nothing_new_is_refused_as_before() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let older = story
        .alice
        .device_list(3, &story.alice.two_devices(&story.key));

    let outcome = story.accept(&profile, &older);

    assert_eq!(outcome.err(), Some(not_newer(3, 6)));
    assert_eq!(story.stored_set(&profile), Vec::<RevokedKey>::new());
}

#[test]
fn an_older_list_with_a_broken_signature_teaches_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut broken = story.revoking_v4.clone();
    // The record ends with its format field (a tag byte and a one-byte
    // value), so the last signature byte is the third from the end.
    let last_signature_byte = broken.len() - 3;
    broken[last_signature_byte] ^= 1;

    let outcome = story.accept(&profile, &broken);

    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerRecord(RecordError::InvalidSignature))
    );
    let contact = story.contact(&profile);
    assert!(!story.is_revoked_in(&contact));
    assert_eq!(story.stored_set(&profile), Vec::<RevokedKey>::new());
}

#[test]
fn an_older_list_of_another_account_teaches_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let bob = Person::new(super::BOB_SEED);
    let bobs_list = bob.device_list(4, &bob.first_devices());

    let outcome = story.accept(&profile, &bobs_list);

    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerRecord(RecordError::WrongAccount))
    );
    assert_eq!(story.stored_set(&profile), Vec::<RevokedKey>::new());
}

#[test]
fn the_same_list_served_again_does_not_bring_a_revoked_device_back() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    drop(profile);
    let reopened = disk.open();

    // A node serves version 6 again: it lists `K` as active.
    let again = story.accept(&reopened, &story.listing_v6).unwrap();

    assert!(again.device_list().active_device(device(2)).is_none());
    assert!(story.is_revoked_in(&story.contact(&reopened)));
    // Control: the served list alone, without what the contact holds, has
    // `K` active. Only what the contact learned keeps the device out.
    let alone =
        VerifiedDeviceList::verify(&story.listing_v6, again.identity_doc().keys(), None).unwrap();
    assert!(alone.active_device(device(2)).is_some());
}

#[test]
fn the_same_list_served_again_still_selects_the_active_device() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    drop(profile);
    let reopened = disk.open();

    let again = story.accept(&reopened, &story.listing_v6).unwrap();

    assert!(again.device_list().active_device(device(1)).is_some());
    assert!(story.is_revoked_in(&story.contact(&reopened)));
}

mod cap;
mod device_notices;
mod floor_implied;
mod fork;
mod key_set;
mod notice_bound;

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

#[test]
fn a_stored_record_of_the_retired_format_two_does_not_load() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    super::damage_stored_record(&profile, |record| {
        assert_eq!(record[0], 5);
        record[0] = 2;
    });
    drop(profile);

    let loaded = disk.open().contact(&story.alice.account_id());

    assert_eq!(
        loaded.err(),
        Some(SdkError::Store(StoreError::Contact(
            ContactError::ContactMalformed
        )))
    );
}
