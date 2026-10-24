// SPDX-License-Identifier: AGPL-3.0-only
//! A revocation learned from an older `DeviceList` and joined in memory (ADR
//! 0011 section 2.6 points 4 and 6) survives a restart and a newer list that
//! omits it (PS-449). The profile is a real `SQLCipher` file, the account keys
//! and the lists are really signed; a restart is the profile opened again.
//!
//! The story: device 2 (key `K`) was added, then revoked by a list (version 4)
//! that an owner device published; another owner device that never saw that
//! list published version 6 with `K` still listed.

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    error::{DirectoryError, RecordError},
    identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList},
};
use pigeon_net::directory::RecordKind;
use pigeon_store::{
    contacts::{self, MAX_STALE_DEVICE_LISTS},
    error::StoreError,
};

use super::{
    Disk, PUBLIC, Person, alice, damage_stored_record, equivocation, fixture::device, held,
    not_newer,
};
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
        let alice = alice();
        let key = DeviceAuthKey::generate().unwrap();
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
    assert_eq!(
        contact.stale_device_lists(),
        std::slice::from_ref(&story.revoking_v4)
    );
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
    assert_eq!(restarted.stale_device_lists(), [revoking_v6]);
}

#[test]
fn a_newer_list_that_carries_the_revocation_makes_the_stale_list_unnecessary() {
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

    assert_eq!(restarted.stale_device_lists().len(), 0);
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
    assert_eq!(story.contact(&profile).stale_device_lists().len(), 1);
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
    assert_eq!(story.contact(&profile).stale_device_lists().len(), 0);
}

#[test]
fn an_older_list_with_a_broken_signature_teaches_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut broken = story.revoking_v4.clone();
    if let Some(last) = broken.last_mut() {
        *last ^= 1;
    }

    let outcome = story.accept(&profile, &broken);

    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerRecord(RecordError::InvalidSignature))
    );
    let contact = story.contact(&profile);
    assert!(!story.is_revoked_in(&contact));
    assert_eq!(contact.stale_device_lists().len(), 0);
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
    assert_eq!(story.contact(&profile).stale_device_lists().len(), 0);
}

#[test]
fn a_stored_stale_list_that_was_edited_does_not_load() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    // The last byte of the record is the last byte of the stale list.
    damage_stored_record(&profile, |record| {
        if let Some(last) = record.last_mut() {
            *last ^= 1;
        }
    });
    drop(profile);

    let loaded = disk.open().contact(&story.alice.account_id());

    assert!(matches!(loaded, Err(SdkError::PeerRecord(_))));
}

#[test]
fn a_stored_stale_list_that_teaches_nothing_does_not_load() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    let contact = story.accept(&profile, &story.listing_v6).unwrap();
    let plain = contact.to_record().unwrap();
    // A genuine, older list that revokes nothing: the encoder of the contact
    // never stores one.
    let harmless = story.alice.device_list(2, &story.alice.first_devices());
    let planted = plain
        .clone()
        .with_stale_device_lists(vec![harmless])
        .unwrap();
    contacts::replace(
        &profile.database,
        &story.alice.account_id(),
        Some(&plain),
        &planted,
    )
    .unwrap();
    drop(profile);

    let loaded = disk.open().contact(&story.alice.account_id());

    assert_eq!(
        loaded.err(),
        Some(SdkError::Store(StoreError::ContactMalformed))
    );
}

#[test]
fn a_contact_written_with_no_stale_list_loads_with_none() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    drop(profile);

    let contact = story.contact(&disk.open());

    assert_eq!(contact.stale_device_lists().len(), 0);
    assert!(!story.is_revoked_in(&contact));
}

/// A genuine list of `version` that revokes one new key, as device 2.
fn revoking_a_new_key(alice: &Person, version: u64) -> Vec<u8> {
    let key = DeviceAuthKey::generate().unwrap();
    let mut devices: DeviceSet = alice.two_devices(&key);
    devices.revoke(&key.public_key().unwrap()).unwrap();
    alice.device_list(version, &devices)
}

#[test]
fn the_stale_lists_are_capped_and_the_one_over_the_cap_is_refused_whole() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    let versions: Vec<u64> = (1..).take(MAX_STALE_DEVICE_LISTS + 1).collect();
    let lists: Vec<Vec<u8>> = versions
        .iter()
        .map(|version| revoking_a_new_key(&alice, *version))
        .collect();
    for list in &lists[..MAX_STALE_DEVICE_LISTS] {
        profile
            .accept_contact(&alice.account_id(), &doc, list)
            .unwrap();
    }

    let over = profile.accept_contact(&alice.account_id(), &doc, &lists[MAX_STALE_DEVICE_LISTS]);

    assert_eq!(
        over.err(),
        Some(SdkError::Store(StoreError::ContactStaleListsFull))
    );
    drop(profile);
    let contact = held(&disk.open(), &alice);
    assert_eq!(contact.stale_device_lists().len(), MAX_STALE_DEVICE_LISTS);
    assert_eq!(
        contact.device_list().devices().revoked().len(),
        MAX_STALE_DEVICE_LISTS
    );
}

#[tokio::test]
async fn resolving_a_stored_contact_with_its_pins_never_selects_a_revoked_device() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    drop(profile);
    let contact = story.contact(&disk.open());
    let served = story.alice.served(&story.doc, &story.listing_v6);
    let account_id = story.alice.account_id();

    // A node serves version 6 again: it lists `K` as active.
    let outcome = served.resolve_with(&account_id, 2, &contact.pins()).await;

    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerBundle(DirectoryError::DeviceNotActive))
    );
    // Control: the served list alone, without what the contact holds, has
    // `K` active. Only the pins keep the device out.
    let alone =
        VerifiedDeviceList::verify(&story.listing_v6, contact.identity_doc().keys(), None).unwrap();
    assert!(alone.active_device(device(2)).is_some());
}

#[tokio::test]
async fn resolving_a_stored_contact_with_its_pins_still_selects_the_active_device() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    drop(profile);
    let contact = story.contact(&disk.open());

    let peer = story
        .alice
        .served(&story.doc, &story.listing_v6)
        .resolve_with(&story.alice.account_id(), 1, &contact.pins())
        .await
        .unwrap();

    assert_eq!(peer.device().device_id(), device(1));
    assert!(story.is_revoked_in(&contact));
}

// An equal-version fork (ADR 0011 section 2.6 point 6.1): two owner devices
// published version 6, one revoking `K` and one not.

impl Story {
    /// Version 6 written by the other owner device: revokes `K`.
    fn revoking_fork_v6(&self) -> Vec<u8> {
        self.alice
            .device_list(6, &super::revoked(&self.alice, &self.key))
    }
}

#[test]
fn an_equal_version_fork_that_revokes_a_key_is_learned_by_a_contact() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let fork = story.revoking_fork_v6();

    let outcome = story.accept(&profile, &fork);

    assert_eq!(outcome.err(), Some(equivocation(RecordKind::DeviceList)));
    drop(profile);
    let contact = story.contact(&disk.open());
    assert!(story.is_revoked_in(&contact));
    assert!(contact.device_list().active_device(device(2)).is_none());
    assert_eq!(contact.stale_device_lists(), std::slice::from_ref(&fork));
    assert_eq!(contact.device_list().version(), 6);
}

#[test]
fn a_fork_leaves_the_newest_list_and_its_bytes_as_they_were() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();

    drop(story.accept(&profile, &story.revoking_fork_v6()));

    let record = contacts::load(&profile.database, &story.alice.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(record.device_list().bytes(), story.listing_v6);
    assert_eq!(record.device_list().version(), 6);
}

#[test]
fn a_fork_replayed_reports_the_equivocation_again_and_stores_nothing_more() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let fork = story.revoking_fork_v6();
    drop(story.accept(&profile, &fork));

    let again = story.accept(&profile, &fork);

    assert_eq!(again.err(), Some(equivocation(RecordKind::DeviceList)));
    assert_eq!(story.contact(&profile).stale_device_lists().len(), 1);
}

#[test]
fn a_fork_that_revokes_nothing_new_is_an_equivocation_and_stores_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    // Signing is randomized: the same devices again are another record.
    let harmless_fork = story
        .alice
        .device_list(6, &story.alice.two_devices(&story.key));

    let outcome = story.accept(&profile, &harmless_fork);

    assert_eq!(outcome.err(), Some(equivocation(RecordKind::DeviceList)));
    let contact = story.contact(&profile);
    assert!(!story.is_revoked_in(&contact));
    assert_eq!(contact.stale_device_lists().len(), 0);
}

#[test]
fn a_fork_takes_no_listed_key_and_no_addition_from_the_fork() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let newcomer = DeviceAuthKey::generate().unwrap();
    let mut devices = super::revoked(&story.alice, &story.key);
    devices
        .add(device(3), newcomer.public_key().unwrap())
        .unwrap();

    drop(story.accept(&profile, &story.alice.device_list(6, &devices)));

    let contact = story.contact(&profile);
    assert!(story.is_revoked_in(&contact));
    assert!(contact.device_list().active_device(device(3)).is_none());
}

#[test]
fn a_fork_with_a_broken_signature_teaches_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut broken = story.revoking_fork_v6();
    if let Some(last) = broken.last_mut() {
        *last ^= 1;
    }

    let outcome = story.accept(&profile, &broken);

    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerRecord(RecordError::InvalidSignature))
    );
    let contact = story.contact(&profile);
    assert!(!story.is_revoked_in(&contact));
    assert_eq!(contact.stale_device_lists().len(), 0);
}

#[test]
fn a_revocation_learned_from_a_fork_survives_a_newer_list_that_omits_it() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    drop(story.accept(&profile, &story.revoking_fork_v6()));
    let omitting_v7 = story.alice.device_list(7, &story.alice.first_devices());

    let joined = story.accept(&profile, &omitting_v7).unwrap();
    drop(profile);
    let restarted = story.contact(&disk.open());

    assert!(story.is_revoked_in(&joined));
    assert!(story.is_revoked_in(&restarted));
    assert_eq!(restarted.device_list().version(), 7);
}

#[test]
fn a_fork_over_the_stale_list_cap_is_refused_whole() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    for version in (1_u64..).take(MAX_STALE_DEVICE_LISTS) {
        let list = revoking_a_new_key(&alice, version);
        profile
            .accept_contact(&alice.account_id(), &doc, &list)
            .unwrap();
    }

    let over = profile.accept_contact(&alice.account_id(), &doc, &revoking_a_new_key(&alice, 20));

    assert_eq!(
        over.err(),
        Some(SdkError::Store(StoreError::ContactStaleListsFull))
    );
    drop(profile);
    let contact = held(&disk.open(), &alice);
    assert_eq!(contact.stale_device_lists().len(), MAX_STALE_DEVICE_LISTS);
}

#[tokio::test]
async fn resolving_a_stored_contact_against_a_fork_reports_it_and_stores_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    let contact = story.accept(&profile, &story.listing_v6).unwrap();
    let served = story.alice.served(&story.doc, &story.revoking_fork_v6());

    let outcome = served
        .resolve_with(&story.alice.account_id(), 1, &contact.pins())
        .await;

    assert_eq!(outcome.err(), Some(equivocation(RecordKind::DeviceList)));
    assert_eq!(story.contact(&profile).stale_device_lists().len(), 0);
}
