// SPDX-License-Identifier: AGPL-3.0-only
//! The checkpoint a contact holds of its joined list (spec §3.10.4 points 7.1
//! and 7.7, row D22): the floor, the compacted count and the `added_at` of
//! every revoked key and every reload pair the record holds, so a restart
//! loses no floor and a later floor can drop a key the record holds.
//!
//! [`HeldCheckpoint::check`] is the one body of the read-back rules for the
//! constructor, the encoder and the decoder; [`HeldCheckpoint::is_followed_by`]
//! and [`HeldCheckpoint::covers`] are the replacement rule: the floor and the
//! count never go lower, and a revoked key or a reload pair of the held record
//! may leave only when the floor of the replacement is above its `added_at`.
//! The value rules live once: `pigeon_proto`'s `checkpoint_is_paired` and
//! `floor_covers`, `pigeon_crypto`'s `checkpoint::never_lowers`. Each refusal
//! and why: ADR 0011, module notes of `crates/store/src/contacts.rs`, "The
//! checkpoint".

use std::collections::BTreeMap;

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::checkpoint;
use pigeon_proto::identity_records::{checkpoint_is_paired, floor_covers};

use super::revoked::{KEY_LEN, RevokedKey, RevokedKeys};
use super::{ContactRecord, ReloadPair, malformed};
#[cfg(doc)]
use crate::error::ContactError;
use crate::error::StoreError;

/// A device key and the version of the first list that listed it (spec
/// §3.10.4 point 7.1). Public data.
pub type KeyAddedAt = (DeviceAuthPublicKey, u64);

/// A key as the checkpoint looks it up.
pub(super) type KeyBytes = [u8; KEY_LEN];

/// The checkpoint of the joined list a record was written from. Public data.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct HeldCheckpoint {
    pub(super) floor: u64,
    pub(super) compacted_count: u32,
    added_at: BTreeMap<KeyBytes, u64>,
}

impl HeldCheckpoint {
    /// No floor, no count and no `added_at`: the checkpoint of a record that
    /// holds no key and that no compaction reached.
    pub(super) const fn none() -> Self {
        Self {
            floor: 0,
            compacted_count: 0,
            added_at: BTreeMap::new(),
        }
    }

    /// The checkpoint of `floor`, `compacted_count` and `entries`, one entry
    /// per key; the rules against the keys of a record are [`Self::check`].
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when a key has two entries.
    pub(super) fn new(
        floor: u64,
        compacted_count: u32,
        entries: impl IntoIterator<Item = KeyAddedAt>,
    ) -> Result<Self, StoreError> {
        let mut added_at = BTreeMap::new();
        for (key, version) in entries {
            if added_at.insert(key.serialize(), version).is_some() {
                return Err(malformed());
            }
        }
        Ok(Self {
            floor,
            compacted_count,
            added_at,
        })
    }

    /// The `added_at` held for `key`.
    pub(super) fn added_at(&self, key: &DeviceAuthPublicKey) -> Option<u64> {
        self.added_at.get(&key.serialize()).copied()
    }

    /// Checks the checkpoint against the record that holds it (the read-back
    /// rules of ADR 0011, module notes of `contacts.rs`, "The checkpoint").
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when a rule is broken.
    pub(super) fn check(&self, record: &ContactRecord) -> Result<(), StoreError> {
        let pairs: Vec<_> = record
            .reload_guard
            .iter()
            .flat_map(|guard| guard.allowed().iter().chain(guard.pinned()))
            .collect();
        self.check_held(record.revoked_keys.as_slice(), &pairs)
    }

    /// [`Self::check`] for the keys a holder names: its `revoked` keys and its
    /// reload `pairs` (none, for a tombstone). The one body of the rules.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] when a rule is broken.
    pub(super) fn check_held(
        &self,
        revoked: &[RevokedKey],
        pairs: &[&ReloadPair],
    ) -> Result<(), StoreError> {
        let counted = checkpoint_is_paired(self.floor, self.compacted_count);
        let revoked_at_or_above_the_floor = revoked.iter().all(|(_, key)| {
            self.added_at(key)
                .is_some_and(|at| !floor_covers(self.floor, at))
        });
        let every_pair_held = pairs.iter().all(|(_, key)| self.added_at(key).is_some());
        // The three sets hold pairwise different keys (`ReloadGuard::fits`), so
        // with every held key present, equal sizes mean no other key.
        let only_held_keys = self.added_at.len() == revoked.len() + pairs.len();
        let none_zero = self.added_at.values().all(|&at| at != 0);
        if counted
            && revoked_at_or_above_the_floor
            && every_pair_held
            && only_held_keys
            && none_zero
        {
            Ok(())
        } else {
            Err(malformed())
        }
    }

    /// Whether a replacement under `newer` keeps the floor and the count: never
    /// lower ([`checkpoint::never_lowers`], the one place of the rule).
    pub(super) const fn is_followed_by(&self, newer: &Self) -> bool {
        checkpoint::never_lowers(
            self.floor,
            self.compacted_count,
            newer.floor,
            newer.compacted_count,
        )
    }

    /// Whether a holder of this checkpoint and of the `revoked` keys beside it goes forward to the
    /// holder of `newer` and `newer_revoked`: the floor and the count never go lower, and every
    /// revoked key is kept unless the floor of `newer` revokes it (row D22). The one body of the
    /// rule for a replaced contact and for the contact that follows a tombstone.
    pub(super) fn is_followed_by_keeping(
        &self,
        revoked: &RevokedKeys,
        newer: &Self,
        newer_revoked: &RevokedKeys,
    ) -> bool {
        self.is_followed_by(newer)
            && revoked.is_kept_by(newer_revoked, |key| self.covers(newer, key))
    }

    /// Whether the floor of `newer` revokes `key`, a key this checkpoint holds:
    /// its `added_at` here is below that floor, so the key may leave the
    /// record (row D22).
    pub(super) fn covers(&self, newer: &Self, key: &KeyBytes) -> bool {
        self.added_at
            .get(key)
            .is_some_and(|&at| floor_covers(newer.floor, at))
    }
}

impl ContactRecord {
    /// This contact with the checkpoint of its joined list: `floor`,
    /// `compacted_count` and the `added_at` of each key the record holds as a
    /// revoked key or a reload pair, one entry per key, in any order. Called
    /// after the revoked keys and the reload guard are set.
    ///
    /// # Errors
    ///
    /// [`ContactError::ContactMalformed`] for a floor of 0 with a count that
    /// is not 0 or the reverse, an `added_at` of 0, a key with two entries, an
    /// entry for a key the record does not hold, a held key without an entry,
    /// and a revoked key whose `added_at` is below `floor`.
    pub fn with_checkpoint(
        mut self,
        floor: u64,
        compacted_count: u32,
        added_at: Vec<KeyAddedAt>,
    ) -> Result<Self, StoreError> {
        let checkpoint = HeldCheckpoint::new(floor, compacted_count, added_at)?;
        checkpoint.check(&self)?;
        self.checkpoint = checkpoint;
        Ok(self)
    }

    /// The floor of the joined list; 0 when no compaction reached it.
    #[must_use]
    pub const fn floor(&self) -> u64 {
        self.checkpoint.floor
    }

    /// The compacted count of the joined list (a lower bound, spec §3.10.4
    /// point 7.3).
    #[must_use]
    pub const fn compacted_count(&self) -> u32 {
        self.checkpoint.compacted_count
    }

    /// The `added_at` the record holds for `key`, a revoked key or a reload
    /// pair; `None` for any other key.
    #[must_use]
    pub fn added_at(&self, key: &DeviceAuthPublicKey) -> Option<u64> {
        self.checkpoint.added_at(key)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use pigeon_crypto::mothers::device_auth_public_key;

    #[test]
    fn a_key_with_two_entries_is_refused() {
        let repeated = device_auth_public_key();
        assert_eq!(
            HeldCheckpoint::new(0, 0, [(repeated, 1), (repeated, 2)]).err(),
            Some(malformed())
        );
    }

    #[test]
    fn the_floor_and_the_count_are_followed_only_when_neither_goes_lower() {
        let held = HeldCheckpoint::new(15, 2, []).expect("no entry");
        let at = |floor, count| HeldCheckpoint::new(floor, count, []).expect("no entry");
        assert!(held.is_followed_by(&at(15, 2)));
        assert!(held.is_followed_by(&at(16, 3)));
        assert!(!held.is_followed_by(&at(14, 2)));
        assert!(!held.is_followed_by(&at(15, 1)));
    }

    #[test]
    fn a_held_key_is_covered_only_by_a_floor_above_its_added_at() {
        let k = device_auth_public_key();
        let held = HeldCheckpoint::new(0, 0, [(k, 7)]).expect("one entry");
        let floor = |floor| HeldCheckpoint::new(floor, 1, []).expect("no entry");
        assert!(!held.covers(&floor(7), &k.serialize()));
        assert!(held.covers(&floor(8), &k.serialize()));
        assert!(
            !held.covers(&floor(8), &device_auth_public_key().serialize()),
            "a key it does not hold"
        );
    }
}
