// SPDX-License-Identifier: AGPL-3.0-only
//! The aggregate rule of the notices (spec section 3.10.4 point 6.6) on a real
//! `SQLCipher` file with a real key: a notice names a device only while the
//! stored contact holds its key as revoked, the others are counted in the one
//! aggregate, a contact never passes 1 024 + 1 notices, a full set of notices
//! never refuses a revocation, and an acknowledge subtracts what was shown.

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::mothers::{self, Account};

use super::codec::{self, MAX_ENTRIES};
use super::{
    ContactDeviceNotice, ContactDevicesRemoved, ContactNotices, MAX_REVOKED_KEYS, NAME_PREFIX,
    acknowledge, pending, raise_in,
};
use crate::contacts::{self, ContactRecord, RevokedKey, SignedRecord};
use crate::database::Database;
use crate::test_fixture::real_keys;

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
        ContactRecord::new(
            self.account.identity_pq_public_key().clone(),
            SignedRecord::new(1, self.identity_doc.clone()).unwrap(),
            SignedRecord::new(version, version.to_be_bytes().to_vec()).unwrap(),
        )
        .with_revoked_keys(revoked.iter().map(|held| held.revoked).collect())
        .unwrap()
        .with_checkpoint(
            checkpoint.0,
            checkpoint.1,
            revoked
                .iter()
                .map(|held| (held.revoked.1, held.added_at))
                .collect(),
        )
        .unwrap()
    }

    /// Stores `record` over `held` and raises the notices of `revoked` in one
    /// transaction, as the SDK does.
    fn store(
        &self,
        held: Option<&ContactRecord>,
        record: &ContactRecord,
        revoked: &[RevokedKey],
    ) -> ContactNotices {
        self.database
            .transaction(|transaction| {
                contacts::replace_in(transaction, self.account_id(), held, record)?;
                raise_in(transaction, self.account_id(), record, revoked, AT)
            })
            .unwrap()
    }

    fn pending(&self) -> ContactNotices {
        pending(&self.database).unwrap()
    }

    /// The keys of the pending notices that name a device.
    fn pending_keys(&self) -> Vec<[u8; 33]> {
        self.pending()
            .devices()
            .iter()
            .map(|notice| notice.key().serialize())
            .collect()
    }

    /// The count of the pending aggregate, if there is one.
    fn removed(&self) -> Option<u32> {
        let pending = self.pending();
        assert!(pending.removed().len() <= 1, "one aggregate per contact");
        pending.removed().first().map(ContactDevicesRemoved::count)
    }

    /// How many entries the stored record holds.
    fn stored_entries(&self) -> usize {
        let names = self.database.names_with_prefix(NAME_PREFIX).unwrap();
        assert_eq!(names.len(), 1);
        let notices = codec::decode(&self.database.get(&names[0]).unwrap().unwrap()).unwrap();
        notices.devices.len() + usize::from(notices.aggregate.is_some())
    }
}

/// A revoked key and its `added_at`.
#[derive(Clone, Copy)]
struct Held {
    revoked: RevokedKey,
    added_at: u64,
}

fn key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// `count` revoked keys first listed at `added_at`.
fn held(count: usize, added_at: u64) -> Vec<Held> {
    (0..count)
        .map(|index| Held {
            revoked: (
                DeviceId::new(u8::try_from(index % 127 + 1).unwrap()).unwrap(),
                key(),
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
    let raised = profile.store(Some(&base), &holding, &revoked_of(&all));
    assert_eq!(raised.devices().len(), all.len());
    holding
}

#[test]
fn a_contact_at_1024_pending_notices_still_commits_a_floor_that_drops_tombstones_and_revokes_new_keys()
 {
    let profile = Profile::new();
    let dropped = held(3, DROPPED_AT);
    let kept = held(MAX_REVOKED_KEYS - 3, FLOOR);
    let holding = notified(&profile, &dropped, &kept);
    assert_eq!(profile.pending().devices().len(), MAX_REVOKED_KEYS);
    // The floor drops the three keys first listed below it and revokes three
    // new keys, so the revoked set is at its cap again.
    let new = held(3, FLOOR + 6);
    let after: Vec<Held> = kept.iter().chain(&new).copied().collect();
    let compacted = profile.record(20, (FLOOR, 3), &after);

    let raised = profile.store(Some(&holding), &compacted, &revoked_of(&new));

    assert_eq!(
        raised
            .devices()
            .iter()
            .map(|notice| notice.key().serialize())
            .collect::<Vec<_>>(),
        sorted_keys(&new),
        "each new key raises its notice"
    );
    assert_eq!(raised.removed().len(), 1);
    assert_eq!(raised.removed()[0].count(), 3, "the three dropped keys");
    assert_eq!(profile.pending_keys(), sorted_keys(&after));
    assert_eq!(profile.removed(), Some(3));
    assert_eq!(
        profile.stored_entries(),
        MAX_ENTRIES,
        "1 024 + the aggregate"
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

    assert_eq!(raised.devices(), [], "no notice names it");
    assert_eq!(raised.removed()[0].count(), 1);
    assert_eq!(raised.removed()[0].account_id(), profile.account_id());
    assert_eq!(raised.removed()[0].raised_at_unix_seconds(), AT);
    assert_eq!(profile.pending_keys(), Vec::<[u8; 33]>::new());
    assert_eq!(profile.removed(), Some(1));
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

    assert_eq!(raised.removed()[0].count(), 5, "2 + 3");
    assert_eq!(profile.removed(), Some(5));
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

    assert!(raised.is_empty());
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

    assert!(raised.is_empty());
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
    notices.aggregate = Some(codec::Aggregate {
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
fn with_aggregate(profile: &Profile, count: usize) {
    let holding = notified(profile, &held(count, DROPPED_AT), &[]);
    let compacted = profile.record(20, (FLOOR, u32::try_from(count).unwrap()), &[]);
    profile.store(Some(&holding), &compacted, &[]);
}

fn shown(profile: &Profile, count: u32) -> ContactDevicesRemoved {
    ContactDevicesRemoved {
        account_id: *profile.account_id(),
        count,
        raised_at_unix_seconds: AT,
    }
}

#[test]
fn acknowledging_the_aggregate_shown_deletes_it() {
    let profile = Profile::new();
    with_aggregate(&profile, 3);
    let read = profile.pending().removed()[0].clone();

    acknowledge(&profile.database, &[], &[read]).unwrap();

    assert!(profile.pending().is_empty());
    assert_eq!(
        profile.database.names_with_prefix(NAME_PREFIX).unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn acknowledging_a_stale_count_leaves_the_removals_counted_since() {
    let profile = Profile::new();
    with_aggregate(&profile, 3);

    acknowledge(&profile.database, &[], &[shown(&profile, 2)]).unwrap();

    assert_eq!(profile.removed(), Some(1));
}

#[test]
fn of_two_counts_shown_for_one_contact_the_largest_is_subtracted() {
    let profile = Profile::new();
    with_aggregate(&profile, 5);

    acknowledge(
        &profile.database,
        &[],
        &[shown(&profile, 2), shown(&profile, 3)],
    )
    .unwrap();

    assert_eq!(profile.removed(), Some(2), "5 - 3, not 5 - 2 - 3");
}

#[test]
fn acknowledging_a_device_notice_keeps_the_aggregate_and_the_reverse() {
    let profile = Profile::new();
    let dropped = held(2, DROPPED_AT);
    let kept = held(2, FLOOR);
    let holding = notified(&profile, &dropped, &kept);
    let compacted = profile.record(20, (FLOOR, 2), &kept);
    profile.store(Some(&holding), &compacted, &[]);
    let pending = profile.pending();
    let first: Vec<ContactDeviceNotice> = pending.devices()[..1].to_vec();

    acknowledge(&profile.database, &first, &[]).unwrap();

    assert_eq!(
        profile.pending_keys(),
        [pending.devices()[1].key().serialize()]
    );
    assert_eq!(profile.removed(), Some(2));

    acknowledge(&profile.database, &[], &[shown(&profile, 2)]).unwrap();

    assert_eq!(
        profile.pending_keys(),
        [pending.devices()[1].key().serialize()]
    );
    assert_eq!(profile.removed(), None);
}

#[test]
fn what_a_raise_returns_is_empty_only_when_it_raised_nothing_and_its_parts_are_its_two_lists() {
    let profile = Profile::new();
    let base = profile.record(10, (0, 0), &[]);
    profile.store(None, &base, &[]);
    let kept = held(1, FLOOR);
    let holding = profile.record(11, (0, 0), &kept);
    // A notice that names a device and no aggregate.
    let named = profile.store(Some(&base), &holding, &revoked_of(&kept));
    // An aggregate and no notice that names a device.
    let compacted = profile.record(20, (FLOOR + 1, 1), &[]);
    let counted = profile.store(Some(&holding), &compacted, &[]);

    assert!(!named.is_empty(), "a named notice is something");
    assert!(!counted.is_empty(), "an aggregate is something");
    assert!(ContactNotices::default().is_empty());
    let (devices, removed) = named.clone().into_parts();
    assert_eq!(
        (devices.as_slice(), removed.as_slice()),
        (named.devices(), named.removed())
    );
    assert_eq!(devices.len(), 1);
    let (devices, removed) = counted.clone().into_parts();
    assert_eq!(
        (devices.as_slice(), removed.as_slice()),
        (counted.devices(), counted.removed())
    );
    assert_eq!(removed.len(), 1);
}
