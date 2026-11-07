// SPDX-License-Identifier: AGPL-3.0-only
//! An equal-version fork (ADR 0011 section 2.6, merge list, point 6.1): two owner devices
//! published version 6, one revoking `K` and one not.

use pigeon_crypto::{device_auth::DeviceAuthKey, error::RecordError};
use pigeon_net::directory::RecordKind;
use pigeon_store::contacts::{self, MAX_REVOKED_KEYS, RevokedKey};

use super::{
    super::{Disk, PUBLIC, alice, equivocation, fixture::device},
    Story,
    key_set::revoking_many_keys,
    stored_set,
};
use crate::error::SdkError;

impl Story {
    /// Version 6 written by the other owner device: revokes `K`.
    fn revoking_fork_v6(&self) -> Vec<u8> {
        self.alice
            .device_list(6, &super::super::revoked(&self.alice, &self.key))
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
    assert_eq!(story.stored_set(&disk.open()), [story.k_entry()]);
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
    assert_eq!(story.stored_set(&profile), [story.k_entry()]);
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
    assert_eq!(story.stored_set(&profile), Vec::<RevokedKey>::new());
}

#[test]
fn a_fork_takes_no_listed_key_and_no_addition_from_the_fork() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let newcomer = DeviceAuthKey::generate_for_tests().unwrap();
    let mut devices = super::super::revoked(&story.alice, &story.key);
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
    assert_eq!(story.stored_set(&profile), Vec::<RevokedKey>::new());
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
    assert_eq!(story.stored_set(&disk.open()), [story.k_entry()]);
}

#[test]
fn a_fork_at_the_cap_is_refused_whole_and_no_held_key_is_lost() {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    let (filling, _) = revoking_many_keys(&alice, 10, MAX_REVOKED_KEYS - 1);
    profile
        .accept_contact(&alice.account_id(), &doc, &filling)
        .unwrap();
    let (fork, _) = revoking_many_keys(&alice, 20, 1);

    let over = profile.accept_contact(&alice.account_id(), &doc, &fork);

    assert_eq!(over.err(), Some(equivocation(RecordKind::DeviceList)));
    drop(profile);
    assert_eq!(stored_set(&disk.open(), &alice).len(), MAX_REVOKED_KEYS - 1);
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
    assert_eq!(story.stored_set(&profile), Vec::<RevokedKey>::new());
}
