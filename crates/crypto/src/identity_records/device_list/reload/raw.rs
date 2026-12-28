// SPDX-License-Identifier: AGPL-3.0-only
//! The first step of a read of the stored state of a contact: the layout of its sets, with the
//! keys as bytes that no canonical check has passed ([`RawReloadState`]), and the one body of the
//! rules of the sets (`checked_sets`), which the typed makers of `reload.rs` call too.
//!
//! A canonical key check is a curve operation, and a stranger fills a contact with 1 024 keys, so
//! a read that returns no key makes none. The bytes never leave this file: a raw state gives the
//! typed state, each key checked once ([`RawReloadState::checked`]), or the revoked keys whose
//! hash a session name holds, each checked before it is returned ([`RawReloadState::revoked_in`]).
//! ADR 0011 section 2.6.7.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_DEVICE_ID, floor_covers};
use pigeon_proto::mailbox_v1::limits::CURVE25519_KEY_TYPE;
use pigeon_store_charter::StoreCharter;

use super::{
    Checkpoint, KeyBytes, Pair, ReloadPairs, StoredCheckpoint, StoredReloadState, StoredRevocations,
};
use crate::account::AccountId;
use crate::address::is_hash_of_unchecked_key_in;
use crate::device::DeviceId;
use crate::device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey};
use crate::error::RecordError;

/// The bytes of a device key and the id it is held under.
pub(super) type RawPair = (DeviceId, KeyBytes);

/// The sets and the checkpoint of a stored state as the caller read them: what the rules judge.
pub(super) struct StoredSets<'a> {
    /// The revoked pairs.
    pub(super) revoked: &'a [RawPair],
    /// The allowed and the pinned pairs, when the state has a reload guard.
    pub(super) guard: Option<(&'a [RawPair], &'a [RawPair])>,
    /// The floor of the joined list.
    pub(super) floor: u64,
    /// The compacted count of the joined list.
    pub(super) compacted_count: u32,
    /// The `added_at` of each held key.
    pub(super) added_at: &'a [(KeyBytes, u64)],
}

/// The stored state of a contact whose layout holds every rule but one: no key was checked for
/// canonical form. It has no reader of a key and no `Debug`.
pub struct RawReloadState {
    revoked: Vec<RawPair>,
    guard: Option<(Vec<RawPair>, Vec<RawPair>)>,
    checkpoint: StoredCheckpoint,
}

impl RawReloadState {
    /// The state the rows of a contact hold: the `revoked` set, the `guard` as `(allowed,
    /// pinned)` when the record has one, the `floor`, the compacted count and the `added_at` of
    /// every held key.
    ///
    /// # Errors
    ///
    /// Those of [`StoredReloadState::from_store`], and [`RecordError::InvalidJoinState`] for a
    /// key with another type byte than `0x05`. No key is checked for canonical form.
    pub fn from_rows(
        revoked: Vec<RawPair>,
        guard: Option<(Vec<RawPair>, Vec<RawPair>)>,
        floor: u64,
        compacted_count: u32,
        added_at: &[(KeyBytes, u64)],
        _charter: &StoreCharter,
    ) -> Result<Self, RecordError> {
        let checkpoint = checked_sets(&StoredSets {
            revoked: &revoked,
            guard: guard
                .as_ref()
                .map(|(allowed, pinned)| (allowed.as_slice(), pinned.as_slice())),
            floor,
            compacted_count,
            added_at,
        })?;
        // Every held key has an `added_at`, so these are all of them.
        if added_at
            .iter()
            .any(|(key, _)| key[0] != CURVE25519_KEY_TYPE)
        {
            return Err(RecordError::InvalidJoinState);
        }
        Ok(Self {
            revoked,
            guard,
            checkpoint,
        })
    }

    /// The state of the contact of `account_id`, each key checked for canonical form once (the
    /// sets hold no key twice).
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidJoinState`] for a key that is not canonical.
    pub fn checked(self, account_id: &AccountId) -> Result<StoredReloadState, RecordError> {
        let guard = self
            .guard
            .map(|(allowed, pinned)| {
                Ok::<_, RecordError>(ReloadPairs {
                    allowed: checked_pairs(&allowed)?,
                    pinned: checked_pairs(&pinned)?,
                })
            })
            .transpose()?;
        Ok(StoredReloadState {
            revocations: StoredRevocations {
                account_id: *account_id,
                entries: checked_pairs(&self.revoked)?,
            },
            guard,
            checkpoint: self.checkpoint,
        })
    }

    /// The revoked keys whose device address hash is in `held`, the hashes that the session names
    /// of the account hold: only these are checked for canonical form. A session name is written
    /// from a canonical key, so a key that is not canonical is no hit.
    #[must_use]
    pub fn revoked_in(
        &self,
        held: &BTreeSet<[u8; DEVICE_ADDRESS_HASH_LEN]>,
    ) -> Vec<DeviceAuthPublicKey> {
        self.revoked
            .iter()
            .filter(|(_, key)| is_hash_of_unchecked_key_in(key, held))
            .filter_map(|(_, key)| DeviceAuthPublicKey::from_serialized(key).ok())
            .collect()
    }
}

/// `pairs` with each key checked for canonical form.
fn checked_pairs(pairs: &[RawPair]) -> Result<Vec<Pair>, RecordError> {
    pairs
        .iter()
        .map(|(device_id, key)| {
            DeviceAuthPublicKey::from_serialized(key)
                .map(|key| (*device_id, key))
                .map_err(|_| RecordError::InvalidJoinState)
        })
        .collect()
}

/// `pairs` as bytes, for the rules.
pub(super) fn raw_pairs(pairs: &[Pair]) -> Vec<RawPair> {
    pairs
        .iter()
        .map(|(device_id, key)| (*device_id, key.serialize()))
        .collect()
}

/// The one body of the rules of a stored state, whatever made it: the rules of each set, the keys
/// of the three sets pairwise different and at most [`MAX_DEVICE_ENTRIES`] in all, and a
/// checkpoint of exactly the held keys, which it returns.
///
/// # Errors
///
/// Those of [`StoredReloadState::from_store`].
pub(super) fn checked_sets(sets: &StoredSets<'_>) -> Result<StoredCheckpoint, RecordError> {
    check_set(sets.revoked, MAX_DEVICE_ENTRIES)?;
    let (allowed, pinned) = sets.guard.unwrap_or_default();
    check_guard(allowed, pinned)?;
    let held = || sets.revoked.iter().chain(allowed).chain(pinned);
    let count = held().count();
    if count > MAX_DEVICE_ENTRIES {
        return Err(RecordError::DeviceListFull);
    }
    let distinct: BTreeSet<&KeyBytes> = held().map(|(_, key)| key).collect();
    if distinct.len() != count {
        return Err(RecordError::DeviceKeyKnown);
    }
    checked_checkpoint(sets, &distinct)
}

/// The rules of one set: at most `cap` pairs, strictly ascending by the bytes of the key (one
/// order and no repeated key, so one set has one encoding).
///
/// # Errors
///
/// [`RecordError::DeviceListFull`] for more pairs; [`RecordError::DeviceKeyKnown`] for a repeated
/// key; [`RecordError::InvalidJoinState`] for any other order.
pub(super) fn check_set(pairs: &[RawPair], cap: usize) -> Result<(), RecordError> {
    if pairs.len() > cap {
        return Err(RecordError::DeviceListFull);
    }
    for pair in pairs.windows(2) {
        match pair[0].1.cmp(&pair[1].1) {
            Ordering::Less => {}
            Ordering::Equal => return Err(RecordError::DeviceKeyKnown),
            Ordering::Greater => return Err(RecordError::InvalidJoinState),
        }
    }
    Ok(())
}

/// The rules of a reload guard: those of each set, the allowed pairs at most one per device id.
///
/// # Errors
///
/// Those of [`check_set`]; [`RecordError::DeviceIdTaken`] when two allowed pairs share an id.
fn check_guard(allowed: &[RawPair], pinned: &[RawPair]) -> Result<(), RecordError> {
    if allowed.len() > usize::from(MAX_DEVICE_ID) {
        return Err(RecordError::DeviceListFull);
    }
    let mut ids = BTreeSet::new();
    for (device_id, _) in allowed {
        if !ids.insert(device_id.get()) {
            return Err(RecordError::DeviceIdTaken(device_id.get()));
        }
    }
    check_set(allowed, MAX_DEVICE_ENTRIES)?;
    check_set(pinned, MAX_DEVICE_ENTRIES)
}

/// The checkpoint of `sets`, whose every held key is in `held`.
///
/// # Errors
///
/// [`RecordError::InvalidJoinState`] for a floor of 0 with a count that is not 0 or the reverse,
/// an `added_at` of 0, a held key without an entry, an entry for a key that is not held, or a
/// revoked key whose `added_at` the floor covers (spec §3.10.4 points 7.1 and 7.7);
/// [`RecordError::DeviceKeyKnown`] for a key with two entries.
fn checked_checkpoint(
    sets: &StoredSets<'_>,
    held: &BTreeSet<&KeyBytes>,
) -> Result<StoredCheckpoint, RecordError> {
    let checkpoint = Checkpoint::stored(sets.floor, sets.compacted_count)
        .ok_or(RecordError::InvalidJoinState)?;
    let mut added_at = BTreeMap::new();
    for (key, version) in sets.added_at {
        if *version == 0 {
            return Err(RecordError::InvalidJoinState);
        }
        if added_at.insert(*key, *version).is_some() {
            return Err(RecordError::DeviceKeyKnown);
        }
    }
    // The held keys are pairwise different, so with every one of them present, equal sizes mean no
    // other key.
    let only_held =
        added_at.len() == held.len() && held.iter().all(|key| added_at.contains_key(*key));
    let revoked_at_or_above_the_floor = sets.revoked.iter().all(|(_, key)| {
        added_at
            .get(key)
            .is_some_and(|at| !floor_covers(sets.floor, *at))
    });
    if only_held && revoked_at_or_above_the_floor {
        Ok(StoredCheckpoint {
            checkpoint,
            added_at,
        })
    } else {
        Err(RecordError::InvalidJoinState)
    }
}
