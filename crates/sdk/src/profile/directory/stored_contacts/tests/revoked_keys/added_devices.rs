// SPDX-License-Identifier: AGPL-3.0-only
//! The count of the devices a contact added (ADR 0011 section 2.6, merge list, point 6.6, table
//! "When an addition is counted"): a verified list that names a device key which the held contact
//! holds in no state adds to one count, in the transaction that stores the list. The first list of
//! an account is the baseline and counts nothing. The profile is a real `SQLCipher` file, the lists
//! are really signed, and a restart is the profile opened again from its file.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceStatus,
};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use pigeon_store::error::{ContactError, StoreError};

use super::{
    super::{Disk, fixture::device, not_newer, set_before_fold_store},
    device_notices::unix_seconds,
    floor_implied::{Story, new_key},
    stored_notices::{NOTICE_PREFIX, lines, listed, listed_added, stored, woke},
};
use crate::{
    ContactDeviceChangeKind,
    error::{SdkError, StoreCause},
    identifiers::AccountId as SdkAccountId,
    profile::Profile,
    test_support::signing::{CheckpointEntry, live, tombstone},
};

/// Alice's list of `version` with no floor: her first device and `others`.
fn list(story: &Story, version: u64, others: &[CheckpointEntry]) -> Vec<u8> {
    let mut entries = vec![story.first_device()];
    entries.extend_from_slice(others);
    story.list(version, 0, 0, &entries)
}

/// A profile that holds Alice's version 10, which names `others` beside her first device.
fn holding(story: &Story, others: &[CheckpointEntry]) -> (Disk, Profile) {
    let (disk, profile) = Disk::new();
    story.accept(&profile, &list(story, 10, others)).unwrap();
    (disk, profile)
}

/// The count of added devices of Alice that the user has not seen.
fn added(profile: &Profile, story: &Story) -> Option<u32> {
    listed_added(profile, &story.alice.account_id())
}

/// What Alice's stored contact holds `key` as.
fn status(profile: &Profile, story: &Story, key: &DeviceAuthPublicKey) -> Option<DeviceStatus> {
    super::super::held(profile, &story.alice)
        .device_list_crypto()
        .devices()
        .status(key)
}

/// Two keys, the smaller first: under one id the larger one is active and the other on standby.
fn two_keys() -> [DeviceAuthPublicKey; 2] {
    let mut keys = [new_key(), new_key()];
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys
}

#[test]
fn a_new_device_raises_one_notice_in_the_list_transaction_and_the_first_list_none() {
    let story = Story::new();
    let (_disk, profile) = Disk::new();
    let account = story.alice.account_id();
    let mut wake = profile.contact_device_notice_wake();

    // Control: the first list names two devices and is the baseline.
    story
        .accept(&profile, &list(&story, 10, &[live(2, story.k, 2)]))
        .unwrap();
    assert_eq!(lines(&profile, &account), []);
    assert!(!woke(&mut wake));

    let before = unix_seconds();
    let newer = list(&story, 11, &[live(2, story.k, 2), live(3, story.l, 11)]);
    story.accept(&profile, &newer).unwrap();

    assert_eq!(
        lines(&profile, &account),
        [(ContactDeviceChangeKind::Added, 1)]
    );
    let (count, raised_at) = stored(&profile, &account).added.unwrap();
    assert_eq!(count, 1);
    assert!((before..=unix_seconds()).contains(&raised_at));
    let changes = profile
        .contact_device_changes(SdkAccountId::from_crypto(account))
        .unwrap();
    assert_eq!(changes[0].last_seen(), Some(raised_at));
    assert!(woke(&mut wake), "the commit that raised it");
    assert_eq!(
        status(&profile, &story, &story.l),
        Some(DeviceStatus::Active(device(3)))
    );
}

#[test]
fn the_devices_of_an_account_that_was_deleted_and_added_again_are_its_new_baseline() {
    let story = Story::new();
    let (_disk, profile) = holding(&story, &[]);
    let account = story.alice.account_id();
    let adding = list(&story, 11, &[live(2, story.k, 11)]);
    // Control: a contact that is held counts the device of the same list.
    story.accept(&profile, &adding).unwrap();
    assert_eq!(added(&profile, &story), Some(1));
    profile.delete_contact(&account).unwrap();
    assert_eq!(lines(&profile, &account), [], "the notices go with it");

    story
        .accept(&profile, &list(&story, 12, &[live(3, story.l, 12)]))
        .unwrap();

    assert_eq!(lines(&profile, &account), []);
}

#[test]
fn the_same_list_an_older_one_and_a_fork_add_nothing() {
    let story = Story::new();
    let (_disk, profile) = holding(&story, &[]);
    let account = story.alice.account_id();
    let adding = list(&story, 11, &[live(2, story.k, 11)]);
    story.accept(&profile, &adding).unwrap();
    let mut wake = profile.contact_device_notice_wake();
    let raised = stored(&profile, &account);

    story.accept(&profile, &adding).unwrap();
    for other in [10, 11] {
        // An older list and a fork of the held one, each with a device nobody saw.
        let stale = list(&story, other, &[live(3, new_key(), other)]);
        let refused = story.accept(&profile, &stale);
        assert_eq!(refused.err(), Some(not_newer(other, 11)));
        // One that also revokes a key is learned from, and only the revocation counts.
        let teaching = [live(3, new_key(), other), tombstone(4, new_key(), other)];
        drop(story.accept(&profile, &list(&story, other, &teaching)));
    }

    let after = stored(&profile, &account);
    assert_eq!(after.added, raised.added);
    assert_eq!(after.named.len(), 2, "premise: both were learned from");
    assert!(woke(&mut wake), "for the two removals");
}

#[test]
fn a_known_key_that_is_omitted_pinned_listed_again_or_active_again_adds_nothing() {
    let story = Story::new();
    let [small, large] = two_keys();
    let (disk, profile) = holding(&story, &[live(2, large, 2)]);
    // Control: a key that is new is counted, also when it goes on standby at once.
    let beside = list(&story, 21, &[live(2, small, 2)]);
    story.accept(&profile, &beside).unwrap();
    assert_eq!(
        status(&profile, &story, &small),
        Some(DeviceStatus::Standby(device(2)))
    );
    assert_eq!(added(&profile, &story), Some(1));
    drop(profile);
    let profile = disk.open();
    let states = || [&small, &large].map(|key| status(&profile, &story, key).unwrap());
    let standby = DeviceStatus::Standby(device(2));
    assert_eq!(states(), [standby; 2], "premise: the reload pinned both");

    // Both omitted, then both listed: the larger one is active again.
    story.accept(&profile, &list(&story, 22, &[])).unwrap();
    assert_eq!(states(), [standby; 2], "still known");
    let both = list(&story, 23, &[live(2, small, 2), live(2, large, 2)]);
    story.accept(&profile, &both).unwrap();

    assert_eq!(states(), [standby, DeviceStatus::Active(device(2))]);
    assert_eq!(added(&profile, &story), Some(1), "no second count");
}

#[test]
fn a_key_seen_before_a_restart_raises_nothing_when_it_is_listed_again() {
    let story = Story::new();
    let (disk, profile) = holding(&story, &[live(2, story.k, 2)]);
    // Version 11 omits K, so the record keeps K in its reload guard.
    story.accept(&profile, &list(&story, 11, &[])).unwrap();
    assert!(
        story.stored(&profile).reload_state().guard().is_some(),
        "premise"
    );
    drop(profile);
    let reopened = disk.open();

    let again = list(&story, 12, &[live(2, story.k, 2)]);
    story.accept(&reopened, &again).unwrap();

    assert_eq!(added(&reopened, &story), None);
    // Control: a key this profile never held is counted.
    let new = list(&story, 13, &[live(2, story.k, 2), live(3, story.l, 13)]);
    story.accept(&reopened, &new).unwrap();
    assert_eq!(added(&reopened, &story), Some(1));
}

#[test]
fn a_device_refused_at_the_cap_is_counted_by_the_list_that_adds_it() {
    let story = Story::new();
    // The held list is one entry below the cap: the first device and tombstones below the floor of
    // the last list.
    let fillers: Vec<CheckpointEntry> = (0..MAX_DEVICE_ENTRIES - 2)
        .map(|_| tombstone(5, new_key(), 10))
        .collect();
    let (_disk, profile) = holding(&story, &fillers);

    let two = [live(2, story.k, 21), live(3, story.l, 21)];
    story.accept(&profile, &list(&story, 21, &two)).unwrap();
    assert_eq!(status(&profile, &story, &story.k), None, "refused");
    assert_eq!(added(&profile, &story), None);

    let dropped = u32::try_from(fillers.len()).unwrap();
    let entries = [story.first_device(), two[0], two[1]];
    story
        .accept(&profile, &story.list(22, 15, dropped, &entries))
        .unwrap();

    assert_eq!(
        status(&profile, &story, &story.k),
        Some(DeviceStatus::Active(device(2)))
    );
    assert_eq!(added(&profile, &story), Some(2));
}

#[test]
fn a_key_that_arrives_revoked_is_a_removal_only_and_stays_one_when_it_is_listed_again() {
    let story = Story::new();
    let (_disk, profile) = holding(&story, &[]);
    let account = story.alice.account_id();
    let removed_only = [(ContactDeviceChangeKind::Removed, 1)];

    story
        .accept(&profile, &list(&story, 11, &[tombstone(2, story.k, 11)]))
        .unwrap();
    assert_eq!(lines(&profile, &account), removed_only);

    // A newer list that names the key as a device: it stays revoked.
    story
        .accept(&profile, &list(&story, 12, &[live(2, story.k, 11)]))
        .unwrap();

    assert_eq!(
        status(&profile, &story, &story.k),
        Some(DeviceStatus::Revoked(device(2)))
    );
    assert_eq!(lines(&profile, &account), removed_only);
}

#[test]
fn a_key_that_a_floor_dropped_is_new_when_a_list_names_it_again() {
    let story = Story::new();
    let (_disk, profile) = holding(&story, &[live(2, story.k, 2)]);
    let account = story.alice.account_id();
    // The floor 15 drops K, which was first listed below it.
    let compacted = story.list(20, 15, 1, &[story.first_device()]);
    story.accept(&profile, &compacted).unwrap();
    assert_eq!(status(&profile, &story, &story.k), None, "forgotten");
    assert_eq!(
        lines(&profile, &account),
        [(ContactDeviceChangeKind::Removed, 1)]
    );

    let again = story.list(21, 15, 1, &[story.first_device(), live(2, story.k, 21)]);
    story.accept(&profile, &again).unwrap();

    assert_eq!(
        lines(&profile, &account),
        [
            (ContactDeviceChangeKind::Removed, 1),
            (ContactDeviceChangeKind::Added, 1)
        ]
    );
}

#[test]
fn each_new_device_of_a_list_is_counted_in_one_commit_and_the_next_list_adds_to_the_count() {
    let story = Story::new();
    let (_disk, profile) = holding(&story, &[]);
    let mut wake = profile.contact_device_notice_wake();
    let three = [
        live(2, story.k, 11),
        live(3, story.l, 11),
        live(4, story.m, 11),
    ];

    story.accept(&profile, &list(&story, 11, &three)).unwrap();

    assert_eq!(added(&profile, &story), Some(3));
    assert!(woke(&mut wake));
    let mut four = three.to_vec();
    four.push(live(5, new_key(), 12));
    story.accept(&profile, &list(&story, 12, &four)).unwrap();
    assert_eq!(added(&profile, &story), Some(4));
}

#[test]
fn a_loop_of_200_adds_and_removals_stays_in_the_bound() {
    const TURNS: u32 = 200;
    let story = Story::new();
    let (_disk, profile) = holding(&story, &[]);
    let account = story.alice.account_id();
    let mut gone: Vec<CheckpointEntry> = Vec::new();
    let mut version = 10;

    for turn in 1..=TURNS {
        // Each list adds one device and removes the one of the list before.
        version += 1;
        let key = new_key();
        let mut listing = gone.clone();
        listing.push(live(2, key, version));
        story
            .accept(&profile, &list(&story, version, &listing))
            .unwrap();
        assert_eq!(added(&profile, &story), Some(turn));
        assert_eq!(
            listed(&profile, &account),
            (turn > 1).then(|| turn - 1),
            "turn {turn}"
        );
        gone.push(tombstone(2, key, version));
    }
    story
        .accept(&profile, &list(&story, version + 1, &gone))
        .unwrap();
    assert_eq!(
        lines(&profile, &account),
        [
            (ContactDeviceChangeKind::Removed, TURNS),
            (ContactDeviceChangeKind::Added, TURNS)
        ]
    );

    let names = profile.database.names_with_prefix(NOTICE_PREFIX).unwrap();
    let record = profile.database.get(&names[0]).unwrap().unwrap();
    assert_eq!(names.len(), 1);
    assert_eq!(
        record.len(),
        3 + 200 * 43 + 13,
        "one entry for the additions"
    );
}

#[test]
fn a_rolled_back_list_leaves_no_notice() {
    let story = Story::new();
    let (_disk, profile) = holding(&story, &[]);
    let (_other_disk, other) = holding(&story, &[]);
    let account = story.alice.account_id();
    let adding = list(&story, 11, &[live(2, story.k, 11)]);
    let learned = story.accept(&other, &adding).unwrap();
    let read = profile.read_contact(&account).unwrap().unwrap();
    let mut wake = profile.contact_device_notice_wake();
    let changed = StoreError::Contact(ContactError::ContactChanged);

    let failed = profile.store_contact_with(&account, Some(&read), &learned, |_| Err(changed));

    assert_eq!(failed.err(), Some(SdkError::Store(StoreCause(changed))));
    assert_eq!(lines(&profile, &account), []);
    assert!(!woke(&mut wake));
    assert_eq!(status(&profile, &story, &story.k), None);

    // Control: the same store that succeeds counts the device and wakes.
    profile
        .store_contact_with(&account, Some(&read), &learned, |_| Ok(()))
        .unwrap();
    assert_eq!(added(&profile, &story), Some(1));
    assert!(woke(&mut wake));
}

#[test]
fn a_store_that_lost_its_swap_counts_against_the_contact_as_it_is_now() {
    let story = Story::new();
    let (disk, profile) = holding(&story, &[]);
    let other = disk.open();
    let k = live(2, story.k, 11);
    let first = list(&story, 11, &[k]);
    let both = list(&story, 12, &[k, live(3, story.l, 12)]);
    let (account, doc) = (story.alice.account_id(), story.doc.clone());
    // Another handle stores version 11 between the decision on version 12 and its store.
    let _hook = set_before_fold_store(move || {
        drop(other.accept_contact_crypto(&account, &doc, &first));
    });

    story.accept(&profile, &both).unwrap();

    assert_eq!(added(&profile, &story), Some(2), "K once and L once");
}
