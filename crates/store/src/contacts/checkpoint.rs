// SPDX-License-Identifier: AGPL-3.0-only
//! The checkpoint a contact holds of its joined list (spec §3.10.4 points 7.1
//! and 7.7, row D22): the floor, the compacted count and the `added_at` of
//! every revoked key and every reload pair the record holds, so a restart
//! loses no floor and a later floor can drop a key the record holds.
//!
//! The read-back rules (a paired floor and count, an `added_at` for every held
//! key and for no other, none zero, a revoked key at or above the floor) live
//! once in `StoredCheckpoint` of `pigeon-crypto`, which the load path and the
//! writer both go through. Here is the replacement rule: [`is_followed_by`] and
//! [`covers`]: the floor and the count never go lower, and a revoked key or a
//! reload pair of the held record may leave only when the floor of the
//! replacement is above its `added_at`. The value rules live once: `pigeon_proto`'s
//! `floor_covers`, `pigeon_crypto`'s `checkpoint::never_lowers`. Each refusal and
//! why: ADR 0011, module notes of `crates/store/src/contacts.rs`, "The
//! checkpoint".

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::checkpoint;
use pigeon_crypto::identity_records::device_list::reload::StoredCheckpoint;
use pigeon_proto::identity_records::floor_covers;

use super::ContactRecord;
use super::revoked::{RevokedKey, is_kept_by};

/// A device key and the version of the first list that listed it (spec
/// §3.10.4 point 7.1). Public data.
pub type KeyAddedAt = (DeviceAuthPublicKey, u64);

/// Whether a replacement under `newer` keeps the floor and the count: never
/// lower ([`checkpoint::never_lowers`], the one place of the rule).
pub(super) const fn is_followed_by(held: &StoredCheckpoint, newer: &StoredCheckpoint) -> bool {
    checkpoint::never_lowers(
        held.floor(),
        held.compacted_count(),
        newer.floor(),
        newer.compacted_count(),
    )
}

/// Whether a holder of the checkpoint `held` and of the `held_revoked` keys beside it goes forward
/// to the holder of `newer` and `newer_revoked`: the floor and the count never go lower, and
/// every revoked key is kept unless the floor of `newer` revokes it (row D22). The one body of
/// the rule for a replaced contact and for the contact that follows a tombstone.
pub(super) fn is_followed_by_keeping(
    (held_revoked, held): (&[RevokedKey], &StoredCheckpoint),
    (newer_revoked, newer): (&[RevokedKey], &StoredCheckpoint),
) -> bool {
    is_followed_by(held, newer)
        && is_kept_by(held_revoked, newer_revoked, |key| covers(held, newer, key))
}

/// Whether the floor of `newer` revokes `key`, a key `held` holds: its `added_at` there is below
/// that floor, so the key may leave the record (row D22).
pub(super) fn covers(
    held: &StoredCheckpoint,
    newer: &StoredCheckpoint,
    key: &DeviceAuthPublicKey,
) -> bool {
    held.added_at(key)
        .is_some_and(|at| floor_covers(newer.floor(), at))
}

impl ContactRecord {
    /// The floor of the joined list; 0 when no compaction reached it.
    #[must_use]
    pub const fn floor(&self) -> u64 {
        self.state.checkpoint().floor()
    }

    /// The compacted count of the joined list (a lower bound, spec §3.10.4
    /// point 7.3).
    #[must_use]
    pub const fn compacted_count(&self) -> u32 {
        self.state.checkpoint().compacted_count()
    }

    /// The `added_at` the record holds for `key`, a revoked key or a reload
    /// pair; `None` for any other key.
    #[must_use]
    pub fn added_at(&self, key: &DeviceAuthPublicKey) -> Option<u64> {
        self.state.checkpoint().added_at(key)
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;
    use pigeon_crypto::mothers::{account_keys_a, device_auth_public_key};
    use pigeon_store_charter::StoreCharter;

    use super::*;

    /// A checkpoint of `floor`, `compacted_count` and `entries`, held beside no
    /// revoked key and no pair: the state only checks the pairs it has.
    fn checkpoint_of(floor: u64, compacted_count: u32, entries: &[KeyAddedAt]) -> StoredCheckpoint {
        let account_id = *account_keys_a().expect("account keys").account_id();
        // The entries are pins of one guard, so every key is held.
        let mut pinned: Vec<_> = entries
            .iter()
            .map(|(key, _)| (pigeon_crypto::device::DeviceId::new(1).expect("id"), *key))
            .collect();
        pinned.sort_by_key(|(_, key)| key.serialize());
        StoredReloadState::from_store(
            &account_id,
            Vec::new(),
            Some((Vec::new(), pinned)),
            floor,
            compacted_count,
            entries.to_vec(),
            &StoreCharter::mint(),
        )
        .expect("a checkpoint of the stored form")
        .checkpoint()
        .clone()
    }

    #[test]
    fn the_floor_and_the_count_are_followed_only_when_neither_goes_lower() {
        let held = checkpoint_of(15, 2, &[]);
        let at = |floor, count| checkpoint_of(floor, count, &[]);
        assert!(is_followed_by(&held, &at(15, 2)));
        assert!(is_followed_by(&held, &at(16, 3)));
        assert!(!is_followed_by(&held, &at(14, 2)));
        assert!(!is_followed_by(&held, &at(15, 1)));
    }

    #[test]
    fn a_held_key_is_covered_only_by_a_floor_above_its_added_at() {
        let k = device_auth_public_key();
        let held = checkpoint_of(0, 0, &[(k, 7)]);
        let floor = |floor| checkpoint_of(floor, 1, &[]);
        assert!(!covers(&held, &floor(7), &k));
        assert!(covers(&held, &floor(8), &k));
        assert!(
            !covers(&held, &floor(8), &device_auth_public_key()),
            "a key it does not hold"
        );
    }
}
