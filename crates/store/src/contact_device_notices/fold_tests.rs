// SPDX-License-Identifier: AGPL-3.0-only
//! The aggregate rules of the notices (spec section 3.10.4 point 6.6) on a real
//! `SQLCipher` file with a real key: a notice names a device only while the
//! stored contact holds its key as revoked, the other removed devices are
//! counted in one aggregate and the added ones in another, a contact never
//! passes 1 024 + 2 entries, a full set of notices never refuses a list, and an
//! acknowledge subtracts what was shown, of its own kind only.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::mothers::device_auth_public_key;
use pigeon_crypto::mothers::{self, Account};

use super::codec::{self, Aggregate, Notices};
use super::{
    AddedDevices, MAX_REVOKED_KEYS, NAME_PREFIX, RemovedDevices, acknowledge_added,
    acknowledge_removed, device_changes, raise_in,
};
use crate::contacts::{self, ContactRecord, RevokedKey, SignedRecord};
use crate::database::Database;
use crate::test_fixture::{Holding, real_keys};

/// The `added_at` of the keys a floor of [`FLOOR`] drops.
const DROPPED_AT: u64 = 1;
/// The floor of the compacting records, and the `added_at` of every key it
/// keeps.
const FLOOR: u64 = 5;
/// The local time of every raise.
const AT: u64 = 1_800_000_000;

/// A profile database on a file that lives as long as the value, holding the
/// contact of test account A under its signed `IdentityDoc`.
struct Profile {
    _directory: tempfile::TempDir,
    database: Database,
    account: Account,
    identity_doc: Vec<u8>,
}

impl Profile {
    fn new() -> Self {
        let (_, database_key, _) = real_keys("contact device notices test password");
        let directory = tempfile::tempdir().unwrap();
        let database =
            Database::create(&directory.path().join("profile.db"), &database_key).unwrap();
        Self {
            _directory: directory,
            database,
            account: Account::of(mothers::provisioning_a()),
            identity_doc: Account::of(mothers::provisioning_a()).doc(1, &["public"]),
        }
    }

    fn account_id(&self) -> &AccountId {
        self.account.keys().account_id()
    }

    /// The contact of version `version` that holds `revoked` (each with its
    /// `added_at`) as revoked, under the checkpoint `(floor, count)`.
    fn record(&self, version: u64, checkpoint: (u64, u32), revoked: &[Held]) -> ContactRecord {
        let record = ContactRecord::new(
            self.account_id(),
            self.account.identity_pq_public_key().clone(),
            SignedRecord::new(1, self.identity_doc.clone()).unwrap(),
            SignedRecord::new(version, version.to_be_bytes().to_vec()).unwrap(),
        );
        Holding::revoking(revoked.iter().map(|held| held.revoked).collect())
            .checkpoint(
                checkpoint.0,
                checkpoint.1,
                revoked
                    .iter()
                    .map(|held| (held.revoked.1, held.added_at))
                    .collect(),
            )
            .on(record)
            .unwrap()
    }

    /// Stores `record` over `held` and raises the notices of `revoked` in one
    /// transaction, as the SDK does.
    fn store(
        &self,
        held: Option<&ContactRecord>,
        record: &ContactRecord,
        revoked: &[RevokedKey],
    ) -> bool {
        self.store_adding(held, record, revoked, (0, AT))
    }

    /// As [`Profile::store`], for a record that also adds devices: how many, and
    /// the local time of the raise.
    fn store_adding(
        &self,
        held: Option<&ContactRecord>,
        record: &ContactRecord,
        revoked: &[RevokedKey],
        (added, at): (u32, u64),
    ) -> bool {
        self.database
            .transaction(|transaction| {
                contacts::replace_in(transaction, self.account_id(), held, record)?;
                raise_in(transaction, self.account_id(), record, revoked, added, at)
            })
            .unwrap()
    }

    /// The notices as stored, or none.
    fn pending(&self) -> Notices {
        let names = self.database.names_with_prefix(NAME_PREFIX).unwrap();
        assert!(names.len() <= 1, "one record per contact");
        names.first().map_or_else(Notices::default, |name| {
            codec::decode(&self.database.get(name).unwrap().unwrap()).unwrap()
        })
    }

    /// The keys of the pending notices that name a device.
    fn pending_keys(&self) -> Vec<[u8; 33]> {
        let devices = self.pending().devices;
        devices.iter().map(|entry| entry.key.serialize()).collect()
    }

    /// The count of the removed devices that no notice names, if there is one.
    fn removed(&self) -> Option<u32> {
        self.pending().removed.map(|aggregate| aggregate.count)
    }

    /// The count and the time of the added devices, if there is one.
    fn added(&self) -> Option<(u32, u64)> {
        let added = self.pending().added;
        added.map(|aggregate| (aggregate.count, aggregate.raised_at_unix_seconds))
    }

    /// The line about removed devices a user is shown now, if there is one.
    fn line(&self) -> Option<RemovedDevices> {
        device_changes(&self.database, self.account_id())
            .unwrap()
            .removed
    }

    /// The line about added devices a user is shown now, if there is one.
    fn added_line(&self) -> Option<AddedDevices> {
        device_changes(&self.database, self.account_id())
            .unwrap()
            .added
    }

    /// Takes the line about removed devices shown now back.
    fn acknowledge_what_is_shown(&self) {
        acknowledge_removed(&self.database, self.line().unwrap()).unwrap();
    }
}

/// A revoked key and its `added_at`.
#[derive(Clone, Copy)]
struct Held {
    revoked: RevokedKey,
    added_at: u64,
}

/// `count` revoked keys first listed at `added_at`.
fn held(count: usize, added_at: u64) -> Vec<Held> {
    (0..count)
        .map(|index| Held {
            revoked: (
                DeviceId::new(u8::try_from(index % 127 + 1).unwrap()).unwrap(),
                device_auth_public_key(),
            ),
            added_at,
        })
        .collect()
}

fn revoked_of(held: &[Held]) -> Vec<RevokedKey> {
    held.iter().map(|held| held.revoked).collect()
}

fn sorted_keys(held: &[Held]) -> Vec<[u8; 33]> {
    let mut keys: Vec<_> = held.iter().map(|held| held.revoked.1.serialize()).collect();
    keys.sort_unstable();
    keys
}

/// A profile whose contact holds `dropped` (first listed at [`DROPPED_AT`])
/// and `kept` (at [`FLOOR`]) as revoked, each with a pending notice.
fn notified(profile: &Profile, dropped: &[Held], kept: &[Held]) -> ContactRecord {
    let base = profile.record(10, (0, 0), &[]);
    profile.store(None, &base, &[]);
    let all: Vec<Held> = dropped.iter().chain(kept).copied().collect();
    let holding = profile.record(11, (0, 0), &all);
    assert!(profile.store(Some(&base), &holding, &revoked_of(&all)));
    assert_eq!(profile.pending().devices.len(), all.len());
    holding
}

#[test]
fn a_contact_at_1024_pending_notices_still_commits_a_floor_that_drops_tombstones_and_revokes_new_keys()
 {
    let profile = Profile::new();
    let dropped = held(3, DROPPED_AT);
    let kept = held(MAX_REVOKED_KEYS - 3, FLOOR);
    let holding = notified(&profile, &dropped, &kept);
    assert_eq!(profile.pending().devices.len(), MAX_REVOKED_KEYS);
    // The floor drops the three keys first listed below it and revokes three
    // new keys, so the revoked set is at its cap again.
    let new = held(3, FLOOR + 6);
    let after: Vec<Held> = kept.iter().chain(&new).copied().collect();
    let compacted = profile.record(20, (FLOOR, 3), &after);

    let raised = profile.store(Some(&holding), &compacted, &revoked_of(&new));

    assert!(raised);
    assert_eq!(profile.pending_keys(), sorted_keys(&after));
    assert_eq!(profile.removed(), Some(3), "the three dropped keys");
    assert_eq!(
        profile.line().map(|line| line.count()),
        Some(u32::try_from(MAX_REVOKED_KEYS).unwrap() + 3),
        "one line counts the 1 024 and the three"
    );
}

#[test]
fn the_notice_of_a_key_raised_in_the_commit_whose_record_does_not_hold_it_is_counted_at_once() {
    let profile = Profile::new();
    let base = profile.record(10, (0, 0), &[]);
    profile.store(None, &base, &[]);
    let newer = profile.record(11, (0, 0), &[]);
    // A live key a floor revoked: the store finds it newly revoked, the record
    // holds no tombstone of it.
    let implied = held(1, DROPPED_AT);

    let raised = profile.store(Some(&base), &newer, &revoked_of(&implied));

    assert!(raised);
    assert_eq!(profile.pending_keys(), Vec::<[u8; 33]>::new());
    assert_eq!(profile.removed(), Some(1));
    let line = profile.line().unwrap();
    assert_eq!((line.count(), line.last_seen_unix_seconds()), (1, Some(AT)));
}

#[test]
fn a_later_floor_adds_to_the_pending_aggregate() {
    let profile = Profile::new();
    let first_drop = held(2, DROPPED_AT);
    let second_drop = held(3, FLOOR);
    let holding = notified(&profile, &first_drop, &second_drop);
    let first = profile.record(20, (FLOOR, 2), &second_drop);
    profile.store(Some(&holding), &first, &[]);
    assert_eq!(profile.removed(), Some(2));
    let second = profile.record(30, (FLOOR + 1, 5), &[]);

    let raised = profile.store(Some(&first), &second, &[]);

    assert!(raised);
    assert_eq!(profile.removed(), Some(5), "2 + 3");
    assert_eq!(profile.pending_keys(), Vec::<[u8; 33]>::new());
}

#[test]
fn a_replay_of_the_same_record_writes_nothing_and_raises_nothing() {
    let profile = Profile::new();
    let dropped = held(2, DROPPED_AT);
    let kept = held(1, FLOOR);
    let holding = notified(&profile, &dropped, &kept);
    let compacted = profile.record(20, (FLOOR, 2), &kept);
    profile.store(Some(&holding), &compacted, &[]);
    let names = profile.database.names_with_prefix(NAME_PREFIX).unwrap();
    let before = profile.database.get(&names[0]).unwrap().unwrap().to_vec();

    let raised = profile.store(Some(&compacted), &compacted, &[]);

    assert!(!raised);
    assert_eq!(
        profile.database.get(&names[0]).unwrap().unwrap().to_vec(),
        before
    );
    assert_eq!(profile.removed(), Some(2));
}

#[test]
fn a_store_with_nothing_newly_revoked_and_no_notice_writes_no_record() {
    let profile = Profile::new();
    let base = profile.record(10, (0, 0), &[]);
    profile.store(None, &base, &[]);
    let revoking = held(1, FLOOR);
    let newer = profile.record(11, (0, 0), &revoking);

    let raised = profile.store(Some(&base), &newer, &[]);

    assert!(!raised);
    assert_eq!(
        profile.database.names_with_prefix(NAME_PREFIX).unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn the_aggregate_count_saturates() {
    let profile = Profile::new();
    let dropped = held(2, DROPPED_AT);
    let holding = notified(&profile, &dropped, &[]);
    // A stored aggregate one below the top, laid out by hand.
    let names = profile.database.names_with_prefix(NAME_PREFIX).unwrap();
    let mut notices = codec::decode(&profile.database.get(&names[0]).unwrap().unwrap()).unwrap();
    notices.removed = Some(Aggregate {
        count: u32::MAX - 1,
        raised_at_unix_seconds: 7,
    });
    profile
        .database
        .put(&names[0], &codec::encode(&notices))
        .unwrap();
    let compacted = profile.record(20, (FLOOR, 2), &[]);

    profile.store(Some(&holding), &compacted, &[]);

    assert_eq!(profile.removed(), Some(u32::MAX));
}

/// A profile whose contact has the pending aggregate of `count` and no notice
/// that names a device.
fn with_aggregate(profile: &Profile, count: usize) -> ContactRecord {
    let holding = notified(profile, &held(count, DROPPED_AT), &[]);
    let compacted = profile.record(20, (FLOOR, u32::try_from(count).unwrap()), &[]);
    profile.store(Some(&holding), &compacted, &[]);
    compacted
}

#[test]
fn acknowledging_the_aggregate_shown_deletes_it() {
    let profile = Profile::new();
    with_aggregate(&profile, 3);

    profile.acknowledge_what_is_shown();

    assert_eq!(profile.line(), None);
    assert_eq!(
        profile.database.names_with_prefix(NAME_PREFIX).unwrap(),
        Vec::<String>::new()
    );
}

/// Stores over `held` a newer contact in which `count` keys that no notice can name were removed.
fn count_more(profile: &Profile, held: &ContactRecord, version: u64, count: usize) {
    let newer = profile.record(version, (FLOOR, 3), &[]);
    let raised = profile.store(
        Some(held),
        &newer,
        &revoked_of(&self::held(count, DROPPED_AT)),
    );
    assert!(raised);
}

#[test]
fn a_removal_counted_after_the_list_stays_pending() {
    let profile = Profile::new();
    let compacted = with_aggregate(&profile, 3);
    let shown = profile.line().unwrap();
    count_more(&profile, &compacted, 21, 2);
    assert_eq!(profile.removed(), Some(5));

    acknowledge_removed(&profile.database, shown).unwrap();

    assert_eq!(profile.removed(), Some(2));
}

#[test]
fn a_count_above_the_stored_one_is_stale_and_removes_no_removal_that_came_after_it() {
    let profile = Profile::new();
    let compacted = with_aggregate(&profile, 3);
    let (first, second) = (profile.line().unwrap(), profile.line().unwrap());
    acknowledge_removed(&profile.database, first).unwrap();
    assert_eq!(profile.removed(), None, "the three were seen");
    count_more(&profile, &compacted, 21, 1);
    assert_eq!(profile.removed(), Some(1), "one new removal");

    acknowledge_removed(&profile.database, second).unwrap();

    assert_eq!(profile.removed(), Some(1), "nobody saw the new one");
    // Control: the count that is stored now ends it.
    profile.acknowledge_what_is_shown();
    assert_eq!(profile.removed(), None);
}

/// A profile whose contact has two notices that name a device, those of the last value, and an
/// aggregate of 2; the contact as stored comes before them.
fn with_both(profile: &Profile) -> (ContactRecord, Vec<Held>) {
    let dropped = held(2, DROPPED_AT);
    let kept = held(2, FLOOR);
    let holding = notified(profile, &dropped, &kept);
    let compacted = profile.record(20, (FLOOR, 2), &kept);
    profile.store(Some(&holding), &compacted, &[]);
    (compacted, kept)
}

#[test]
fn one_line_counts_the_named_and_the_counted_removals_and_takes_both_back() {
    let profile = Profile::new();
    with_both(&profile);
    assert_eq!(profile.line().unwrap().count(), 4, "two named, two counted");

    profile.acknowledge_what_is_shown();

    assert_eq!(profile.line(), None);
}

#[test]
fn a_stale_count_still_takes_back_the_notices_the_line_names() {
    let profile = Profile::new();
    let (contact, kept) = with_both(&profile);
    let (first, second) = (profile.line().unwrap(), profile.line().unwrap());
    acknowledge_removed(&profile.database, first).unwrap();
    // The notice of one of the two keys is raised again beside an aggregate of 1, so the second
    // line names it and shows a count of 2 that is stale.
    let newer = profile.record(21, (FLOOR, 2), &kept);
    let mut raised = revoked_of(&kept[..1]);
    raised.extend(revoked_of(&held(1, DROPPED_AT)));
    profile.store(Some(&contact), &newer, &raised);
    assert_eq!(profile.pending_keys(), sorted_keys(&kept[..1]));
    assert_eq!(profile.removed(), Some(1));

    acknowledge_removed(&profile.database, second).unwrap();

    assert_eq!(profile.pending_keys(), Vec::<[u8; 33]>::new());
    assert_eq!(profile.removed(), Some(1), "the stale count takes nothing");
}

#[test]
fn a_named_removal_that_came_after_the_list_stays_named() {
    let profile = Profile::new();
    let (contact, kept) = with_both(&profile);
    let shown = profile.line().unwrap();
    let late = held(1, FLOOR + 6);
    let all: Vec<Held> = kept.iter().chain(&late).copied().collect();
    let newer = profile.record(21, (FLOOR, 2), &all);
    profile.store(Some(&contact), &newer, &revoked_of(&late));

    acknowledge_removed(&profile.database, shown).unwrap();

    assert_eq!(profile.pending_keys(), sorted_keys(&late));
    assert_eq!(profile.removed(), None);
}

#[test]
fn acknowledging_a_line_that_is_gone_changes_nothing() {
    let profile = Profile::new();
    with_both(&profile);
    let (first, second) = (profile.line().unwrap(), profile.line().unwrap());

    acknowledge_removed(&profile.database, first).unwrap();
    acknowledge_removed(&profile.database, second).unwrap();

    assert_eq!(profile.line(), None);
}

#[test]
fn the_time_of_a_line_is_the_last_one_and_none_when_one_is_unknown() {
    let profile = Profile::new();
    with_both(&profile);
    let name = profile.database.names_with_prefix(NAME_PREFIX).unwrap()[0].clone();
    let time_with = |named: [u64; 2], counted: u64| {
        let mut notices = profile.pending();
        for (entry, time) in notices.devices.iter_mut().zip(named) {
            entry.raised_at_unix_seconds = time;
        }
        if let Some(aggregate) = notices.removed.as_mut() {
            aggregate.raised_at_unix_seconds = counted;
        }
        profile
            .database
            .put(&name, &codec::encode(&notices))
            .unwrap();
        profile.line().unwrap().last_seen_unix_seconds()
    };

    assert_eq!(time_with([7, 9], 8), Some(9), "a named one is the last");
    assert_eq!(time_with([7, 8], 9), Some(9), "a counted one is the last");
    assert_eq!(time_with([0, 9], 8), None, "a named one is unknown");
    assert_eq!(time_with([7, 9], 0), None, "a counted one is unknown");
}

#[test]
fn the_count_of_a_line_saturates() {
    let profile = Profile::new();
    with_both(&profile);
    let name = profile.database.names_with_prefix(NAME_PREFIX).unwrap()[0].clone();
    let mut notices = profile.pending();
    notices.removed = Some(Aggregate {
        count: u32::MAX - 1,
        raised_at_unix_seconds: 7,
    });
    profile
        .database
        .put(&name, &codec::encode(&notices))
        .unwrap();

    assert_eq!(profile.line().unwrap().count(), u32::MAX);
}

/// A profile whose contact has no pending notice, with the contact as stored.
fn with_no_notice(profile: &Profile) -> ContactRecord {
    let base = profile.record(10, (0, 0), &[]);
    profile.store(None, &base, &[]);
    base
}

#[test]
fn added_devices_are_one_count_with_the_time_of_the_last_one() {
    let profile = Profile::new();
    let base = with_no_notice(&profile);
    let first = profile.record(11, (0, 0), &[]);

    assert!(profile.store_adding(Some(&base), &first, &[], (2, AT)));

    assert_eq!(profile.added(), Some((2, AT)));
    let line = profile.added_line().unwrap();
    assert_eq!((line.count(), line.last_seen_unix_seconds()), (2, Some(AT)));
    assert_eq!(profile.line(), None, "no device was removed");

    let second = profile.record(12, (0, 0), &[]);
    assert!(profile.store_adding(Some(&first), &second, &[], (1, AT + 7)));
    assert_eq!(profile.added(), Some((3, AT + 7)));

    // A clock that could not be read then: the count stays right and the line has no time.
    let third = profile.record(13, (0, 0), &[]);
    assert!(profile.store_adding(Some(&second), &third, &[], (1, 0)));
    let line = profile.added_line().unwrap();
    assert_eq!((line.count(), line.last_seen_unix_seconds()), (4, None));
}

#[test]
fn a_store_that_adds_and_removes_nothing_writes_nothing_beside_a_pending_addition() {
    let profile = Profile::new();
    let base = with_no_notice(&profile);
    let adding = profile.record(11, (0, 0), &[]);
    profile.store_adding(Some(&base), &adding, &[], (1, AT));

    let raised = profile.store_adding(Some(&adding), &adding, &[], (0, AT + 7));

    assert!(!raised);
    assert_eq!(profile.added(), Some((1, AT)), "the time stays too");
}

#[test]
fn an_addition_at_1024_named_removals_pushes_out_none() {
    let profile = Profile::new();
    let kept = held(MAX_REVOKED_KEYS, FLOOR);
    let holding = notified(&profile, &[], &kept);
    let every_key = sorted_keys(&kept);
    // Control: the same store without an addition.
    let same = profile.record(12, (0, 0), &kept);
    assert!(!profile.store(Some(&holding), &same, &[]));
    assert_eq!(profile.pending_keys(), every_key);

    let adding = profile.record(13, (0, 0), &kept);
    let raised = profile.store_adding(Some(&same), &adding, &[], (1, AT));

    assert!(raised);
    assert_eq!(profile.pending_keys(), every_key, "each keeps its name");
    assert_eq!((profile.removed(), profile.added()), (None, Some((1, AT))));
}

#[test]
fn a_loop_of_adds_and_removals_past_the_bound_never_passes_the_largest_record() {
    let profile = Profile::new();
    let named = held(MAX_REVOKED_KEYS, FLOOR);
    let mut stored = notified(&profile, &[], &named);
    for turn in 1..=3_u32 {
        // Every turn adds one device and removes one that a floor dropped, so no notice names it.
        let next = profile.record(20 + u64::from(turn), (0, 0), &named);
        let removed = revoked_of(&held(1, DROPPED_AT));
        assert!(profile.store_adding(Some(&stored), &next, &removed, (1, AT)));
        stored = next;

        assert_eq!(
            (profile.removed(), profile.added()),
            (Some(turn), Some((turn, AT)))
        );
        let rows = profile.database.names_with_prefix(NAME_PREFIX).unwrap();
        let record = profile.database.get(&rows[0]).unwrap().unwrap();
        assert_eq!(record.len(), 44_061, "turn {turn}");
    }
    assert_eq!(profile.pending_keys(), sorted_keys(&named));
}

#[test]
fn the_added_count_saturates() {
    let profile = Profile::new();
    let base = with_no_notice(&profile);
    let first = profile.record(11, (0, 0), &[]);
    profile.store_adding(Some(&base), &first, &[], (u32::MAX - 1, AT));
    let second = profile.record(12, (0, 0), &[]);

    profile.store_adding(Some(&first), &second, &[], (2, AT));

    assert_eq!(profile.added(), Some((u32::MAX, AT)));
}

/// Stores over `held` a newer contact that adds `count` devices.
fn add_more(profile: &Profile, held: &ContactRecord, version: u64, count: u32) -> ContactRecord {
    let newer = profile.record(version, (0, 0), &[]);
    assert!(profile.store_adding(Some(held), &newer, &[], (count, AT)));
    newer
}

#[test]
fn an_addition_counted_after_the_list_stays_pending() {
    let profile = Profile::new();
    let base = with_no_notice(&profile);
    let adding = add_more(&profile, &base, 11, 3);
    let shown = profile.added_line().unwrap();
    add_more(&profile, &adding, 12, 2);
    assert_eq!(profile.added(), Some((5, AT)));

    acknowledge_added(&profile.database, shown).unwrap();

    assert_eq!(profile.added(), Some((2, AT)));
}

#[test]
fn a_stale_count_of_added_devices_removes_nothing_and_a_fresh_one_deletes_the_record() {
    let profile = Profile::new();
    let base = with_no_notice(&profile);
    let adding = add_more(&profile, &base, 11, 3);
    let (first, second) = (profile.added_line().unwrap(), profile.added_line().unwrap());
    acknowledge_added(&profile.database, first).unwrap();
    assert_eq!(profile.added(), None, "the three were seen");
    add_more(&profile, &adding, 12, 1);

    acknowledge_added(&profile.database, second).unwrap();

    assert_eq!(profile.added(), Some((1, AT)), "nobody saw the new one");
    let fresh = profile.added_line().unwrap();
    acknowledge_added(&profile.database, fresh).unwrap();
    assert_eq!(
        profile.database.names_with_prefix(NAME_PREFIX).unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn the_acknowledgement_of_one_kind_keeps_the_other() {
    let profile = Profile::new();
    let (contact, kept) = with_both(&profile);
    let adding = profile.record(21, (FLOOR, 2), &kept);
    profile.store_adding(Some(&contact), &adding, &[], (3, AT));
    let (removed, added) = (profile.line().unwrap(), profile.added_line().unwrap());
    assert_eq!((removed.count(), added.count()), (4, 3));

    acknowledge_added(&profile.database, added).unwrap();

    assert_eq!(profile.added_line(), None);
    assert_eq!(profile.line().map(|line| line.count()), Some(4));

    let next = profile.record(22, (FLOOR, 2), &kept);
    profile.store_adding(Some(&adding), &next, &[], (3, AT));
    acknowledge_removed(&profile.database, removed).unwrap();

    assert_eq!(profile.line(), None);
    assert_eq!(profile.added(), Some((3, AT)));
}
