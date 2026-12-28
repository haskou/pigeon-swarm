// SPDX-License-Identifier: AGPL-3.0-only
//! The checkpoint of a [`DeviceSet`] (spec §3.10.4 point 7, ADR 0011 section
//! 2.6.1): a signed floor and the count of the tombstones it dropped. A set
//! with floor F revokes every key first listed below F that it does not hold.
//!
//! Every rule that asks "does this list revoke K" calls
//! [`DeviceSet::revokes`] (in `device_list`, with the public checkpoint API
//! and the one compaction, [`DeviceSet::add_compacting`]), whose body is
//! `Checkpoint::revokes`, the same for the observed set; the join
//! (`merge`), the stale step and the cap fallback (`pinned::PinnedView::learn`,
//! through `DeviceSet::revocations_for`) and the node's rollback rule
//! (`DeviceSet::rolls_back`) live here or call it. A set is kept canonical
//! under its floor (no tombstone below it, row D22) by every join, lesson and
//! signature.

use std::collections::BTreeMap;

use pigeon_proto::identity_records::{
    DeviceEntry, DeviceList, DeviceState, checkpoint_is_paired, floor_covers,
};

use super::DeviceSet;
use super::entry::{Entry, KeyBytes, UNSIGNED_ADDED_AT};
use crate::device_auth::DeviceAuthPublicKey;

/// The floor and the compacted count of a set (spec §3.10.3): 0 and 0 until
/// a compaction reached it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(in crate::identity_records) struct Checkpoint {
    pub(super) floor: u64,
    pub(super) compacted_count: u32,
}

/// What the rules of a floor read of a held entry, whether or not its key was checked for canonical
/// form.
pub(super) trait HeldEntry {
    /// Whether the key is revoked.
    fn is_revoked(&self) -> bool;
    /// The version of the first list that listed the key.
    fn added_at(&self) -> u64;
}

impl HeldEntry for Entry {
    fn is_revoked(&self) -> bool {
        Self::is_revoked(self)
    }

    fn added_at(&self) -> u64 {
        self.added_at
    }
}

impl Checkpoint {
    /// The checkpoint of a decoded list (its canonical rules were checked by
    /// the decoder).
    pub(super) const fn of(list: &DeviceList) -> Self {
        Self {
            floor: list.floor,
            compacted_count: list.compacted_count,
        }
    }

    /// A stored checkpoint, or `None` when the floor is 0 and the count is
    /// not, or the reverse (spec §3.10.4 point 7.1, [`checkpoint_is_paired`]).
    pub(in crate::identity_records) const fn stored(
        floor: u64,
        compacted_count: u32,
    ) -> Option<Self> {
        if checkpoint_is_paired(floor, compacted_count) {
            Some(Self {
                floor,
                compacted_count,
            })
        } else {
            None
        }
    }

    /// Whether the floor covers a key first listed at `added_at`: a set that
    /// lacks the key revokes it, and a tombstone of it is dropped (spec
    /// §3.10.4 points 7.2 and 7.3). The comparison is [`floor_covers`] of
    /// `pigeon-proto`, the one place of the rule (row D22); in this crate
    /// [`Self::revokes`] and every canonical-form rule reach it here.
    pub(in crate::identity_records) const fn covers(self, added_at: u64) -> bool {
        floor_covers(self.floor, added_at)
    }

    /// Whether a set that holds `entries` under this checkpoint revokes `key`,
    /// first listed at `added_at`: a tombstone of `entries`, or a key they do
    /// not hold whose `added_at` the floor covers (spec §3.10.4 point 7.2). The
    /// one body of [`DeviceSet::revokes`], `ObservedSet::revokes` and `RawObservation::revokes`.
    pub(super) fn revokes<E: HeldEntry>(
        self,
        entries: &BTreeMap<KeyBytes, E>,
        key: &DeviceAuthPublicKey,
        added_at: u64,
    ) -> bool {
        entries
            .get(&key.serialize())
            .map_or(self.covers(added_at), HeldEntry::is_revoked)
    }

    /// Whether this checkpoint, of a node's served view, fits the join's
    /// checkpoint `join` at `version` (spec §4.9.4): its floor and count never
    /// above the join's ([`never_lowers`]) and its floor at most the version.
    pub(in crate::identity_records) const fn within(self, join: Self, version: u64) -> bool {
        never_lowers(
            self.floor,
            self.compacted_count,
            join.floor,
            join.compacted_count,
        ) && self.floor <= version
    }

    /// The checkpoint of a join: the larger floor and the larger count, with
    /// nothing added (spec §3.10.4 point 7.3), so the join stays a semilattice.
    pub(super) fn joined(self, other: Self) -> Self {
        Self {
            floor: self.floor.max(other.floor),
            compacted_count: self.compacted_count.max(other.compacted_count),
        }
    }
}

/// Whether a newer checkpoint keeps a held one: the newer floor and the newer
/// compacted count are each at or above the held ones, never lower (spec
/// §3.10.4 point 7, ADR 0011 section 2.6.1 point 5). The one place of the
/// rule: the node's rollback rule (`DeviceSet::rolls_back`), the read-back
/// of a stored join state (`Checkpoint::within`) and a reload in this crate,
/// and a contact replacement in the store, call it.
#[must_use]
pub const fn never_lowers(
    held_floor: u64,
    held_compacted_count: u32,
    newer_floor: u64,
    newer_compacted_count: u32,
) -> bool {
    newer_floor >= held_floor && newer_compacted_count >= held_compacted_count
}

impl DeviceSet {
    /// The keys this set holds, in any state, that `other` does not hold, in
    /// ascending key order.
    pub(in crate::identity_records) fn keys_not_in(
        &self,
        other: &Self,
    ) -> Vec<DeviceAuthPublicKey> {
        self.entries
            .iter()
            .filter(|(key_bytes, _)| !other.entries.contains_key(*key_bytes))
            .map(|(_, entry)| entry.key)
            .collect()
    }

    /// The set with every tombstone below the floor dropped: the floor still
    /// revokes those keys, and carrying them would be a second encoding of
    /// one state (spec §3.10.4 points 7.1 and 7.7, row D22).
    pub(super) fn canonical(mut self) -> Self {
        let checkpoint = self.checkpoint;
        self.entries
            .retain(|_, entry| !(entry.is_revoked() && checkpoint.covers(entry.added_at)));
        self
    }

    /// The set a list of `version` signs: every addition that no list signed
    /// yet takes `version` as its `added_at`, and the set is canonical.
    pub(in crate::identity_records) fn signed_at(&self, version: u64) -> Self {
        let mut signed = self.clone();
        for entry in signed.entries.values_mut() {
            if entry.added_at == UNSIGNED_ADDED_AT {
                entry.added_at = version;
            }
        }
        signed.canonical()
    }

    /// The revocations of this set, as record entries that `held`, the set
    /// of a verifier, reads with the stale step's rule (spec §3.10.4 point
    /// 7.6): every tombstone of this set except those of keys `held` lacks
    /// and already revokes by its floor (they teach nothing), and every key
    /// `held` holds that this set lacks and revokes by its floor, under
    /// `held`'s id and `added_at`. Ascending key order.
    pub(in crate::identity_records) fn revocations_for(&self, held: &Self) -> Vec<DeviceEntry> {
        let mut revocations: BTreeMap<KeyBytes, DeviceEntry> = self
            .entries
            .iter()
            .filter(|(key_bytes, entry)| {
                entry.is_revoked()
                    && (held.entries.contains_key(*key_bytes)
                        || !held.revokes(&entry.key, entry.added_at))
            })
            .map(|(key_bytes, entry)| (*key_bytes, entry.to_record()))
            .collect();
        for (key_bytes, entry) in &held.entries {
            if !self.entries.contains_key(key_bytes) && self.revokes(&entry.key, entry.added_at) {
                let tombstone = DeviceEntry {
                    state: DeviceState::Revoked,
                    ..entry.to_record()
                };
                revocations.insert(*key_bytes, tombstone);
            }
        }
        revocations.into_values().collect()
    }

    /// Whether this set, of a list newer than the one `served` is, revokes
    /// less than the verifier holds (spec §3.10.4 point 7.5, §4.9.4
    /// `CONFLICT`): a floor or a count below `served`'s, a tombstone of
    /// `served` this set does not revoke, or a key this set lists that `join`
    /// revokes (by its floor too). `served` is the served view of a node (the
    /// checkpoint and tombstones of the highest accepted list, never what a
    /// lesson taught, which a publisher cannot fetch); `join` is the whole
    /// join, lessons included, so no learned revocation is undone.
    pub(in crate::identity_records) fn rolls_back(&self, served: &Self, join: &Self) -> bool {
        let lowers_the_checkpoint = !never_lowers(
            served.checkpoint.floor,
            served.checkpoint.compacted_count,
            self.checkpoint.floor,
            self.checkpoint.compacted_count,
        );
        let keeps_a_tombstone_out = served.entries.values().any(|tombstone| {
            tombstone.is_revoked() && !self.revokes(&tombstone.key, tombstone.added_at)
        });
        let revives = self
            .entries
            .values()
            .any(|entry| !entry.is_revoked() && join.revokes(&entry.key, entry.added_at));
        lowers_the_checkpoint || keeps_a_tombstone_out || revives
    }

    /// The served view of this set, a list a node accepts, once `joined` is
    /// the node's join with it (spec §4.9.4): its checkpoint and its
    /// tombstones only, each under `joined`'s entry where `joined` holds the
    /// key, so the stored join writes one entry per key.
    pub(in crate::identity_records) fn served_view(&self, joined: &Self) -> Self {
        let entries = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.is_revoked())
            .map(|(key_bytes, entry)| (*key_bytes, *joined.entries.get(key_bytes).unwrap_or(entry)))
            .collect();
        Self {
            entries,
            checkpoint: self.checkpoint,
        }
    }

    /// Whether the set is canonical under its checkpoint: no tombstone below
    /// the floor and no `added_at` of 0 (a stored set is read back with the
    /// rules of a received list).
    pub(in crate::identity_records) fn is_canonical(&self) -> bool {
        self.entries.values().all(|entry| {
            entry.added_at != 0 && !(entry.is_revoked() && self.checkpoint.covers(entry.added_at))
        })
    }
}

#[cfg(test)]
mod tests {
    //! Each rule of the checkpoint on its own, with real device keys: every
    //! disjunct of the rollback rule fires alone, and every bound sits at its
    //! edge (spec §3.10.4 point 7).

    use std::collections::BTreeMap;

    use super::{Checkpoint, never_lowers};
    use crate::device::DeviceId;
    use crate::device_auth::DeviceAuthPublicKey;
    use crate::error::RecordError;
    use crate::identity_records::device_list::DeviceSet;
    use crate::identity_records::device_list::entry::{Entry, EntryState, UNSIGNED_ADDED_AT};
    use crate::mothers::device_auth_public_key;
    use EntryState::{Listed, Revoked};
    use pigeon_proto::identity_records::{DeviceState, MAX_DEVICE_ENTRIES};

    /// A set under `floor` and `count` of `(key, id, state, added_at)`.
    fn set(
        floor: u64,
        count: u32,
        items: &[(DeviceAuthPublicKey, u8, EntryState, u64)],
    ) -> DeviceSet {
        let entries: BTreeMap<_, _> = items
            .iter()
            .map(|&(key, number, state, added_at)| {
                let entry = Entry {
                    key,
                    device_id: DeviceId::new(number).expect("valid id"),
                    state,
                    added_at,
                };
                (key.serialize(), entry)
            })
            .collect();
        DeviceSet {
            entries,
            checkpoint: Checkpoint {
                floor,
                compacted_count: count,
            },
        }
    }

    #[test]
    fn a_stored_checkpoint_has_a_floor_exactly_when_it_has_a_count() {
        assert_eq!(Checkpoint::stored(0, 0), Some(Checkpoint::default()));
        assert_eq!(
            Checkpoint::stored(5, 1),
            Some(Checkpoint {
                floor: 5,
                compacted_count: 1
            })
        );
        assert_eq!(Checkpoint::stored(0, 1), None);
        assert_eq!(Checkpoint::stored(5, 0), None);
    }

    #[test]
    fn a_newer_checkpoint_keeps_the_held_one_only_with_neither_value_lower() {
        // (case, held floor, held count, newer floor, newer count, kept)
        let table = [
            ("the same floor and count are kept", 5, 2, 5, 2, true),
            ("floor 0 and count 0 kept by itself", 0, 0, 0, 0, true),
            (
                "a higher floor and a higher count are kept",
                5,
                2,
                6,
                3,
                true,
            ),
            ("a floor one lower is refused", 5, 2, 4, 2, false),
            ("a count one lower is refused", 5, 2, 5, 1, false),
            (
                "a higher floor with a lower count is refused",
                5,
                2,
                9,
                1,
                false,
            ),
            (
                "a higher count with a lower floor is refused",
                5,
                2,
                4,
                9,
                false,
            ),
            ("a first compaction after none is kept", 0, 0, 5, 1, true),
        ];
        for (case, held_floor, held_count, newer_floor, newer_count, kept) in table {
            assert_eq!(
                never_lowers(held_floor, held_count, newer_floor, newer_count),
                kept,
                "{case}"
            );
        }
    }

    #[test]
    fn a_joined_checkpoint_takes_each_larger_value_and_adds_nothing() {
        let high_floor = Checkpoint {
            floor: 9,
            compacted_count: 1,
        };
        let high_count = Checkpoint {
            floor: 4,
            compacted_count: 3,
        };
        let joined = Checkpoint {
            floor: 9,
            compacted_count: 3,
        };
        assert_eq!(high_floor.joined(high_count), joined);
        assert_eq!(high_count.joined(high_floor), joined);
    }

    #[test]
    fn the_floor_revokes_an_absent_key_strictly_below_it() {
        let (held, absent) = (device_auth_public_key(), device_auth_public_key());
        let devices = set(6, 1, &[(held, 1, Listed, 2)]);
        assert!(devices.revokes(&absent, 5));
        assert!(!devices.revokes(&absent, 6), "at the floor is a new key");
        assert!(
            !devices.revokes(&held, 2),
            "a held entry answers for itself"
        );
        assert!(set(6, 1, &[(held, 1, Revoked, 7)]).revokes(&held, 7));
    }

    #[test]
    fn canonical_drops_only_the_tombstones_below_the_floor() {
        let [below, at, live] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        let canonical = set(
            6,
            1,
            &[
                (below, 1, Revoked, 5),
                (at, 2, Revoked, 6),
                (live, 3, Listed, 1),
            ],
        )
        .canonical();
        assert_eq!(canonical.added_at(&below), None);
        assert_eq!(canonical.added_at(&at), Some(6));
        assert_eq!(canonical.added_at(&live), Some(1));
        assert!(canonical.is_canonical());
    }

    #[test]
    fn the_keys_not_in_another_set_are_the_ones_it_lacks_in_any_state() {
        let [kept, tombstone, live] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        let previous = set(
            0,
            0,
            &[
                (kept, 1, Listed, 1),
                (tombstone, 2, Revoked, 2),
                (live, 3, Listed, 3),
            ],
        );
        let next = set(15, 2, &[(kept, 1, Revoked, 1)]);
        let mut dropped = vec![tombstone, live];
        dropped.sort_by_key(DeviceAuthPublicKey::serialize);

        assert_eq!(previous.keys_not_in(&next), dropped);
        assert_eq!(
            next.keys_not_in(&previous),
            Vec::<DeviceAuthPublicKey>::new()
        );
    }

    #[test]
    fn a_set_with_a_zero_added_at_or_a_tombstone_below_its_floor_is_not_canonical() {
        let key = device_auth_public_key();
        assert!(set(0, 0, &[(key, 1, Listed, 1)]).is_canonical());
        assert!(!set(0, 0, &[(key, 1, Listed, 0)]).is_canonical());
        assert!(!set(6, 1, &[(key, 1, Revoked, 5)]).is_canonical());
        assert!(set(6, 1, &[(key, 1, Revoked, 6)]).is_canonical());
        assert!(set(6, 1, &[(key, 1, Listed, 5)]).is_canonical());
    }

    #[test]
    fn signing_gives_the_unsigned_additions_the_version_and_keeps_the_rest() {
        let (new, old) = (device_auth_public_key(), device_auth_public_key());
        let signed = set(
            0,
            0,
            &[(new, 1, Listed, UNSIGNED_ADDED_AT), (old, 2, Listed, 3)],
        )
        .signed_at(8);
        assert_eq!(signed.added_at(&new), Some(8));
        assert_eq!(signed.added_at(&old), Some(3));
    }

    /// The held join of the rollback cases: floor 10, count 2, L listed at
    /// 3 and T revoked at 12.
    fn held(l: DeviceAuthPublicKey, t: DeviceAuthPublicKey) -> DeviceSet {
        set(10, 2, &[(l, 1, Listed, 3), (t, 2, Revoked, 12)])
    }

    #[test]
    fn a_newer_set_that_keeps_every_revocation_does_not_roll_back() {
        let [l, t, n] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        let newer = set(
            10,
            2,
            &[(l, 1, Listed, 3), (t, 2, Revoked, 12), (n, 3, Listed, 13)],
        );
        assert!(!newer.rolls_back(&held(l, t), &held(l, t)));
        let raised = set(13, 3, &[(l, 1, Listed, 3), (n, 3, Listed, 13)]);
        assert!(
            !raised.rolls_back(&held(l, t), &held(l, t)),
            "T is revoked by the floor"
        );
    }

    #[test]
    fn each_rollback_rule_fires_on_its_own() {
        let [l, t, k] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        let held = held(l, t);
        let cases = [
            (
                "lower floor",
                set(9, 2, &[(l, 1, Listed, 3), (t, 2, Revoked, 12)]),
            ),
            (
                "lower count",
                set(10, 1, &[(l, 1, Listed, 3), (t, 2, Revoked, 12)]),
            ),
            ("tombstone left out", set(12, 2, &[(l, 1, Listed, 3)])),
            (
                "tombstone revived",
                set(10, 2, &[(l, 1, Listed, 3), (t, 2, Listed, 12)]),
            ),
            (
                "floor-revoked key relisted",
                set(
                    10,
                    2,
                    &[(l, 1, Listed, 3), (t, 2, Revoked, 12), (k, 3, Listed, 9)],
                ),
            ),
        ];
        for (name, newer) in cases {
            assert!(newer.rolls_back(&held, &held), "{name}");
        }
        let at_the_floor = set(
            10,
            2,
            &[(l, 1, Listed, 3), (t, 2, Revoked, 12), (k, 3, Listed, 10)],
        );
        assert!(
            !at_the_floor.rolls_back(&held, &held),
            "a key at the floor is new"
        );
    }

    /// Spec §3.10.4 point 7.5, second bullet: after a lesson the join holds a
    /// higher floor and count and a tombstone the served list lacks; the
    /// checkpoint and omission rules read the served view, the revival rule
    /// the join.
    #[test]
    fn the_checkpoint_and_omission_rules_read_the_served_view_and_the_revival_rule_the_join() {
        let [l, t, j] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        // Served: floor 5, count 2, its tombstone T at 8.
        let served = set(5, 2, &[(t, 2, Revoked, 8)]);
        // The join after a lesson: floor 15, count 3, T dropped below it, J
        // revoked by the lesson only.
        let join = set(15, 3, &[(l, 1, Listed, 3), (j, 3, Revoked, 16)]);
        let newer = |floor, count, items: &[_]| set(floor, count, items);
        let over_served = newer(5, 2, &[(l, 1, Listed, 3), (t, 2, Revoked, 8)]);
        assert!(
            !over_served.rolls_back(&served, &join),
            "a list over the served one omits J and sits below the join's floor"
        );
        let cases = [
            (
                "floor below the served one",
                newer(4, 2, &[(l, 1, Listed, 3), (t, 2, Revoked, 8)]),
            ),
            (
                "count below the served one",
                newer(5, 1, &[(l, 1, Listed, 3), (t, 2, Revoked, 8)]),
            ),
            (
                "served tombstone left out",
                newer(5, 2, &[(l, 1, Listed, 3)]),
            ),
            (
                "lesson tombstone revived",
                newer(
                    5,
                    2,
                    &[(l, 1, Listed, 3), (t, 2, Revoked, 8), (j, 3, Listed, 16)],
                ),
            ),
        ];
        for (name, list) in cases {
            assert!(list.rolls_back(&served, &join), "{name}");
        }
    }

    #[test]
    fn the_served_view_keeps_the_tombstones_and_checkpoint_under_the_join_entries() {
        let [l, t, gone] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        let accepted = set(
            5,
            1,
            &[(l, 1, Listed, 3), (t, 4, Revoked, 8), (gone, 5, Revoked, 6)],
        );
        // The join holds T under a smaller id and dropped `gone` below its
        // floor 7.
        let joined = set(7, 1, &[(l, 1, Listed, 3), (t, 2, Revoked, 8)]);
        let view = accepted.served_view(&joined);
        assert_eq!((view.floor(), view.compacted_count()), (5, 1));
        assert_eq!(view.status(&l), None, "a listed key is not in the view");
        assert_eq!(
            view.entries
                .get(&t.serialize())
                .map(|entry| entry.device_id.get()),
            Some(2)
        );
        assert_eq!(
            view.entries
                .get(&gone.serialize())
                .map(|entry| entry.device_id.get()),
            Some(5)
        );
        assert_eq!(view.entries.len(), 2);
    }

    #[test]
    fn the_revocations_a_set_teaches_include_what_its_floor_implies() {
        let [l, k, n, t, gone] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        // The verifier holds L, K and N live; K was first listed at 1 and N
        // at 5, and its floor 3 already revokes `gone`, which it does not
        // hold.
        let verifier = set(
            3,
            1,
            &[(l, 1, Listed, 2), (k, 2, Listed, 1), (n, 5, Listed, 5)],
        );
        // The received set: its floor 2 implies K, not N (first listed at or
        // above it); T is a new tombstone; `gone` teaches nothing.
        let received = set(
            2,
            1,
            &[(l, 1, Listed, 2), (t, 3, Revoked, 6), (gone, 4, Revoked, 2)],
        );
        let revocations = received.revocations_for(&verifier);
        let mut taught: Vec<_> = revocations
            .iter()
            .map(|entry| (entry.auth_public_key, entry.device_id, entry.added_at))
            .collect();
        taught.sort_unstable();
        let mut expected = vec![(k.serialize(), 2, 1), (t.serialize(), 3, 6)];
        expected.sort_unstable();
        assert_eq!(taught, expected);
        assert!(
            revocations
                .iter()
                .all(|entry| entry.state == DeviceState::Revoked)
        );
    }

    /// A set at the cap under `floor` and `count`: `live` listed as device 1
    /// at 1, and one tombstone under id 2 per `added_at` of `tombstones`,
    /// padded with tombstones at `pad_at` up to [`MAX_DEVICE_ENTRIES`].
    fn at_the_cap(
        floor: u64,
        count: u32,
        live: DeviceAuthPublicKey,
        tombstones: &[(DeviceAuthPublicKey, u64)],
        pad_at: u64,
    ) -> DeviceSet {
        let mut items = vec![(live, 1, Listed, 1)];
        items.extend(
            tombstones
                .iter()
                .map(|&(key, added_at)| (key, 2, Revoked, added_at)),
        );
        while items.len() < MAX_DEVICE_ENTRIES {
            items.push((device_auth_public_key(), 2, Revoked, pad_at));
        }
        set(floor, count, &items)
    }

    fn id(number: u8) -> DeviceId {
        DeviceId::new(number).expect("valid id")
    }

    #[test]
    fn below_the_cap_an_addition_never_compacts() {
        let [live, tombstone, new] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        let mut devices = set(0, 0, &[(live, 1, Listed, 1), (tombstone, 2, Revoked, 1)]);
        devices.add_compacting(id(3), new, 5).expect("added");
        assert_eq!(devices.added_at(&tombstone), Some(1), "nothing dropped");
        assert_eq!((devices.floor(), devices.compacted_count()), (0, 0));
        assert_eq!(devices.added_at(&new), Some(UNSIGNED_ADDED_AT));
    }

    #[test]
    fn at_the_cap_the_addition_drops_and_counts_the_tombstones_below_the_floor() {
        let [live, at_the_floor, below, new] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        let mut devices = at_the_cap(0, 0, live, &[(at_the_floor, 5), (below, 4)], 1);
        devices.add_compacting(id(3), new, 5).expect("compacted");
        let dropped = u32::try_from(MAX_DEVICE_ENTRIES - 2).expect("small");
        assert_eq!((devices.floor(), devices.compacted_count()), (5, dropped));
        assert_eq!(devices.added_at(&below), None);
        assert!(devices.revokes(&below, 4), "the floor still revokes it");
        assert_eq!(
            devices.added_at(&at_the_floor),
            Some(5),
            "at the floor it stays"
        );
        assert_eq!(
            devices.added_at(&live),
            Some(1),
            "a live key is never dropped"
        );
        assert_eq!(devices.added_at(&new), Some(UNSIGNED_ADDED_AT));
        assert_eq!(devices.entries().len(), 3);
    }

    #[test]
    fn a_compaction_raises_the_count_of_an_earlier_one() {
        let [live, above, new] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        // Floor 5 and count 3 from an earlier compaction; the pad sits at 6.
        let mut devices = at_the_cap(5, 3, live, &[(above, 7)], 6);
        devices.add_compacting(id(3), new, 7).expect("compacted");
        let dropped = u32::try_from(MAX_DEVICE_ENTRIES - 2).expect("small");
        assert_eq!(
            (devices.floor(), devices.compacted_count()),
            (7, 3 + dropped)
        );
        assert_eq!(devices.added_at(&above), Some(7));
    }

    #[test]
    fn at_the_cap_every_refusal_leaves_the_set_unchanged() {
        let [live, below, new] = [
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        ];
        let devices = at_the_cap(0, 0, live, &[(below, 1)], 1);
        let cases = [
            (
                "a held tombstone below the floor",
                below,
                5,
                RecordError::DeviceKeyKnown,
            ),
            ("a held live key", live, 5, RecordError::DeviceKeyKnown),
            (
                "no tombstone below the floor",
                new,
                1,
                RecordError::DeviceListFull,
            ),
        ];
        for (name, key, floor, error) in cases {
            let mut attempt = devices.clone();
            assert_eq!(
                attempt.add_compacting(id(3), key, floor),
                Err(error),
                "{name}"
            );
            assert_eq!(attempt, devices, "{name}: the set changed");
        }
        let mut full_count = at_the_cap(5, u32::MAX - 1, live, &[], 6);
        let before = full_count.clone();
        assert_eq!(
            full_count.add_compacting(id(3), new, 7),
            Err(RecordError::DeviceListFull),
            "the count would pass u32::MAX"
        );
        assert_eq!(full_count, before);
    }
}
