// SPDX-License-Identifier: AGPL-3.0-only
//! An equal-version fork (ADR 0011 section 2.6, merge list, point 6.1): two owner devices
//! published version 6, one revoking `K` and one not.

use pigeon_crypto::{
    device_auth::DeviceAuthKey, error::RecordError, identity_records::device_list::DeviceStatus,
};
use pigeon_proto::directory::RecordKind;
use pigeon_store::contacts::{self, MAX_REVOKED_KEYS, RevokedKey};

use super::{
    super::{Disk, PUBLIC, alice, equivocation, fixture::device, not_newer},
    Story,
    key_set::revoking_many_keys,
    stored_set,
};
use crate::{contacts::StoredContact, error::SdkError, profile::Profile};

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
fn a_fork_replayed_teaches_nothing_and_is_refused_as_not_newer() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let fork = story.revoking_fork_v6();
    drop(story.accept(&profile, &fork));

    let again = story.accept(&profile, &fork);

    // The replay teaches nothing: no signature is checked and nothing frames
    // the account again (ADR 0011 section 2.6, merge list, point 6.2).
    assert_eq!(again.err(), Some(not_newer(6, 6)));
    assert_eq!(story.stored_set(&profile), [story.k_entry()]);
}

#[test]
fn a_fork_that_revokes_nothing_new_is_refused_as_not_newer_and_stores_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    // Signing is randomized: the same devices again are another record.
    let harmless_fork = story
        .alice
        .device_list(6, &story.alice.two_devices(&story.key));

    let outcome = story.accept(&profile, &harmless_fork);

    assert_eq!(outcome.err(), Some(not_newer(6, 6)));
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
fn a_fork_at_the_cap_teaches_nothing_and_no_held_key_is_lost() {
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

    assert_eq!(over.err(), Some(not_newer(20, 20)));
    drop(profile);
    assert_eq!(stored_set(&disk.open(), &alice).len(), MAX_REVOKED_KEYS - 1);
}

// Several answers of one fetch (ADR 0011 section 2.6, merge list, point 6.1: a
// fetch that asks several nodes passes every answer on, the lower ones too)

impl Story {
    /// Version 6 written by a third owner device: lists `K` and revokes `J`, a
    /// key the contact has never seen.
    fn fork_v6_revoking(&self, other: &DeviceAuthKey) -> Vec<u8> {
        let mut devices = self.alice.two_devices(&self.key);
        devices.add(device(3), other.public_key().unwrap()).unwrap();
        devices.revoke(&other.public_key().unwrap()).unwrap();
        self.alice.device_list(6, &devices)
    }

    fn is_revoked_key(contact: &StoredContact, key: &DeviceAuthKey) -> bool {
        matches!(
            contact
                .device_list()
                .devices()
                .status(&key.public_key().unwrap()),
            Some(DeviceStatus::Revoked(_))
        )
    }

    fn accept_answers(
        &self,
        profile: &Profile,
        lists: &[&[u8]],
    ) -> Result<StoredContact, SdkError> {
        let answers: Vec<(&[u8], &[u8])> = lists
            .iter()
            .map(|list| (self.doc.as_slice(), *list))
            .collect();
        profile.accept_contact_answers(&self.alice.account_id(), &answers)
    }
}

/// Every order of `items`.
fn orders<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut all = Vec::new();
    for at in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(at);
        for mut tail in orders(&rest) {
            tail.insert(0, first.clone());
            all.push(tail);
        }
    }
    all
}

#[test]
fn every_answer_of_a_fetch_from_several_nodes_reaches_the_stale_step() {
    let (_disk, profile) = Disk::new();
    let other_key = DeviceAuthKey::generate_for_tests().unwrap();
    // Lower (revokes K), a fork of the held version (revokes J), the held list
    // again, and a newer list that omits both revocations.
    let answers_of = |story: &Story| {
        [
            story.revoking_v4.clone(),
            story.fork_v6_revoking(&other_key),
            story.listing_v6.clone(),
            story.alice.device_list(7, &story.alice.first_devices()),
        ]
    };
    for (index, order) in orders(&[0_usize, 1, 2, 3]).into_iter().enumerate() {
        let mut seed = *super::super::fixture::ALICE_SEED;
        seed[0] = b'a' + u8::try_from(index).unwrap();
        let story = Story::of(super::super::fixture::Person::new(&seed));
        story.accept(&profile, &story.listing_v6).unwrap();
        let answers = answers_of(&story);
        let lists: Vec<&[u8]> = order.iter().map(|at| answers[*at].as_slice()).collect();

        let outcome = story.accept_answers(&profile, &lists);

        assert_eq!(
            outcome.err(),
            Some(equivocation(RecordKind::DeviceList)),
            "the fork of the held version is reported in order {order:?}"
        );
        let contact = story.contact(&profile);
        assert!(story.is_revoked_in(&contact), "K in order {order:?}");
        assert!(
            Story::is_revoked_key(&contact, &other_key),
            "J in order {order:?}"
        );
        assert_eq!(contact.device_list().version(), 7, "order {order:?}");
    }
}

#[test]
fn two_answers_at_one_newer_version_give_the_same_result_and_bytes_in_either_order() {
    // Both are version 7, above the held 6; only the second revokes `J`. Taken
    // one after the other, whichever joins first decides whether the other is a
    // fork that teaches or a list that teaches nothing, so the fold sorts them by
    // (version, bytes) and the node answer order cannot change the outcome.
    let other_key = DeviceAuthKey::generate_for_tests().unwrap();
    let story = Story::new();
    let plain_v7 = story.alice.device_list(7, &story.alice.first_devices());
    let mut devices = story.alice.two_devices(&story.key);
    devices
        .add(device(3), other_key.public_key().unwrap())
        .unwrap();
    devices.revoke(&other_key.public_key().unwrap()).unwrap();
    let revoking_v7 = story.alice.device_list(7, &devices);
    let mut seen = Vec::new();
    for lists in [
        [plain_v7.as_slice(), revoking_v7.as_slice()],
        [revoking_v7.as_slice(), plain_v7.as_slice()],
    ] {
        let (_disk, profile) = Disk::new();
        story.accept(&profile, &story.listing_v6).unwrap();

        let outcome = story.accept_answers(&profile, &lists);

        let contact = story.contact(&profile);
        assert!(Story::is_revoked_key(&contact, &other_key), "J is learned");
        seen.push((outcome.err(), contact.device_list_bytes().to_vec()));
    }
    assert_eq!(
        seen[0], seen[1],
        "result and stored bytes do not follow the order"
    );
}

#[test]
fn a_refused_answer_does_not_stop_the_answers_after_it() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut forged = story.revoking_v4.clone();
    if let Some(last) = forged.last_mut() {
        *last ^= 1;
    }

    let outcome = story.accept_answers(&profile, &[&forged, &story.revoking_v4]);

    assert!(outcome.is_ok(), "{:?}", outcome.err());
    assert!(story.is_revoked_in(&story.contact(&profile)));
}

#[test]
fn an_answer_with_a_refused_identity_doc_does_not_stop_the_answers_after_it() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    let newer_doc = story.alice.identity_doc(2, &[PUBLIC]);
    profile
        .accept_contact(&story.alice.account_id(), &newer_doc, &story.listing_v6)
        .unwrap();
    let account = story.alice.account_id();

    // The first answer carries the older doc of version 1 and a list that
    // teaches nothing; the second one teaches the revocation.
    let outcome = profile.accept_contact_answers(
        &account,
        &[
            (&story.doc, &story.listing_v6),
            (&newer_doc, &story.revoking_v4),
        ],
    );

    assert!(outcome.is_ok(), "{:?}", outcome.err());
    assert!(story.is_revoked_in(&story.contact(&profile)));
}

#[test]
fn a_fold_that_loses_the_swap_decides_every_answer_again_from_the_contact_that_won() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    let other_key = DeviceAuthKey::generate_for_tests().unwrap();
    story.accept(&profile, &story.listing_v6).unwrap();
    let other = disk.open();
    let (account, doc) = (story.alice.account_id(), story.doc.clone());
    let newer = story.alice.device_list(7, &story.alice.first_devices());
    let folds = std::rc::Rc::new(std::cell::Cell::new(0_usize));
    let _hook = super::super::set_before_fold_store({
        let folds = std::rc::Rc::clone(&folds);
        move || {
            folds.set(folds.get() + 1);
            if folds.get() == 1 {
                other.accept_contact(&account, &doc, &newer).unwrap();
            }
        }
    });
    let fork = story.fork_v6_revoking(&other_key);

    let outcome = story.accept_answers(&profile, &[&story.revoking_v4, &fork]);

    // The first fold was decided on version 6 and lost the swap to version 7;
    // the second decides both answers again on version 7, where the fork is a
    // lower list and teaches J without a report.
    assert!(outcome.is_ok(), "{:?}", outcome.err());
    assert_eq!(folds.get(), 2, "one store attempt per fold");
    let contact = story.contact(&profile);
    assert!(story.is_revoked_in(&contact), "K, the first answer");
    assert!(Story::is_revoked_key(&contact, &other_key), "J, the second");
    assert_eq!(contact.device_list().version(), 7);
}

#[test]
fn a_fold_stores_the_contact_once_for_all_its_answers() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    let other_key = DeviceAuthKey::generate_for_tests().unwrap();
    story.accept(&profile, &story.listing_v6).unwrap();
    let folds = std::rc::Rc::new(std::cell::Cell::new(0_usize));
    let _hook = super::super::set_before_fold_store({
        let folds = std::rc::Rc::clone(&folds);
        move || folds.set(folds.get() + 1)
    });
    let fork = story.fork_v6_revoking(&other_key);

    drop(story.accept_answers(&profile, &[&story.revoking_v4, &fork]));

    assert_eq!(folds.get(), 1, "one fold, one store");
}
