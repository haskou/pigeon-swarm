// SPDX-License-Identifier: AGPL-3.0-only
//! The reload of a contact's list after a restart: which pairs a verifier
//! keeps as listed and which it pins ([`VerifiedDeviceList::reload_pairs`]),
//! the checkpoint it stores beside them ([`StoredCheckpoint`]), the check that
//! a rebuilt list admits no more than the list it replaces
//! ([`VerifiedDeviceList::admits_no_more_than`]), and the one view through
//! which the tombstone rule reads a set that may hold pins.
//!
//! **Why pins** (ADR 0011 section 2.6, merge list, points 3 to 5). A verifier
//! stores the newest list it accepted and rebuilds its joined list from it
//! ([`VerifiedDeviceList::restricted_to_allowed_pairs`]). The joined list can
//! hold live keys the newest list does not give the same way: a standby key, a
//! key the newest list omits, a key it lists under another id. Dropping them
//! would let the next list add them again by the rules of a fresh join, so a
//! key the joined list kept from its id would become active after a restart. A
//! dropped live entry is therefore kept as a **pin**: it counts for every cap
//! and room check, it takes part in the choice of its id and never holds it (a
//! pinned winner leaves the id with no active key, status `Standby`), and it
//! is lifted only by a newer list the join takes that lists the key live under
//! an id at or below the pinned one; that is exactly the state the joined list
//! holds. The stale step, the trusted revocations, the reload and the cap
//! fallback never lift a pin; a revocation of a pinned key applies on every
//! path.
//!
//! **What a pin cannot do.** Adding a pin never makes a key active in that
//! reload: a pin only blocks its id or is outranked. A pin the joined list
//! never held, under an id below the one a later list gives, moves that key
//! out of the later id and can let another key that list lists there win;
//! deleting a pin can do the same. Both are the class of an allowed-pair swap
//! (a writer of the profile, the profile key), so the store refuses a
//! replacement that drops a pinned key through its writer API.
//!
//! No pin is signed, hashed or written to the wire: the record entry of a pin
//! is a tombstone and the signer refuses a set that holds one.
//!
//! **Why a stored checkpoint** (spec §3.10.4 points 7.1 and 7.7, row D22). The
//! joined list can hold a floor above the newest list's (learned from a stale
//! list or a fork) and an `added_at` for keys the newest list does not carry
//! (a stored tombstone, a pin) or carries higher (the join keeps the smaller).
//! Rebuilt from the newest list alone, the floor would be lost and a key the
//! floor revokes could come back; so the verifier stores the floor, the count
//! and the `added_at` of every key it stores, and the rebuild takes them.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_proto::identity_records::{DeviceEntry, DeviceState};

use super::checkpoint::Checkpoint;
use super::entry::{Entry, EntryState, KeyBytes, UNSIGNED_ADDED_AT};
use super::{DeviceSet, VerifiedDeviceList};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::device_join::stale::{new_tombstones, with_tombstones};

/// The pairs a verifier stores to rebuild a joined list from the newest list
/// it accepted ([`VerifiedDeviceList::reload_pairs`]). Each list is strictly
/// ascending by serialized key; the two hold disjoint keys. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReloadPairs {
    allowed: Vec<(DeviceId, DeviceAuthPublicKey)>,
    pinned: Vec<(DeviceId, DeviceAuthPublicKey)>,
}

impl ReloadPairs {
    /// The active pairs of the joined list that the newest list lists under
    /// the same id: they stay listed after the reload. One per id.
    #[must_use]
    pub fn allowed(&self) -> &[(DeviceId, DeviceAuthPublicKey)] {
        &self.allowed
    }

    /// Every other live entry of the joined list, under the id the joined list
    /// holds it: it is pinned after the reload. Ids may repeat.
    #[must_use]
    pub fn pinned(&self) -> &[(DeviceId, DeviceAuthPublicKey)] {
        &self.pinned
    }
}

/// The checkpoint a verifier stored of the list it joined: the floor, the
/// compacted count and the `added_at` of the keys it stores beside the newest
/// list (module documentation). A key without an entry takes the `added_at`
/// the newest list gives it, or none (then no floor drops or revokes it).
/// Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredCheckpoint {
    checkpoint: Checkpoint,
    added_at: BTreeMap<KeyBytes, u64>,
}

impl StoredCheckpoint {
    /// The stored `floor`, `compacted_count` and `added_at` values, one per
    /// key.
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidJoinState`] for a floor of 0 with a count that is
    /// not 0 or the reverse, or an `added_at` of 0 (spec §3.10.4 point 7.1);
    /// [`RecordError::DeviceKeyKnown`] for a key with two entries.
    pub fn new(
        floor: u64,
        compacted_count: u32,
        added_at: &[(DeviceAuthPublicKey, u64)],
    ) -> Result<Self, RecordError> {
        let checkpoint =
            Checkpoint::stored(floor, compacted_count).ok_or(RecordError::InvalidJoinState)?;
        let mut by_key = BTreeMap::new();
        for (key, version) in added_at {
            if *version == 0 {
                return Err(RecordError::InvalidJoinState);
            }
            if by_key.insert(key.serialize(), *version).is_some() {
                return Err(RecordError::DeviceKeyKnown);
            }
        }
        Ok(Self {
            checkpoint,
            added_at: by_key,
        })
    }

    /// The `added_at` of `key`: the stored one, else the one `newest` gives
    /// it, else none ([`UNSIGNED_ADDED_AT`]).
    pub(super) fn added_at_of(&self, key: &DeviceAuthPublicKey, newest: &DeviceSet) -> u64 {
        self.added_at
            .get(&key.serialize())
            .copied()
            .or_else(|| newest.added_at(key))
            .unwrap_or(UNSIGNED_ADDED_AT)
    }

    /// The stored checkpoint joined with `newest`'s: never below either.
    pub(super) fn joined_with(&self, newest: &DeviceSet) -> Checkpoint {
        self.checkpoint.joined(newest.checkpoint)
    }
}

impl VerifiedDeviceList {
    /// The pairs that rebuild `self`, the joined list, from `newest`, the
    /// newest list it accepted verified alone: the allowed pairs are the
    /// active pairs of `self` that `newest` lists, not pinned, under the same
    /// id; every other key `self` holds as listed or pinned is a pin under the
    /// id `self` holds. Revoked keys are in neither (the verifier stores them).
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] if `newest` is another account's list;
    /// [`RecordError::InvalidJoinState`] if the versions differ (the joined
    /// list carries the version of the newest list it accepted).
    pub fn reload_pairs(&self, newest: &Self) -> Result<ReloadPairs, RecordError> {
        if self.account_id != newest.account_id {
            return Err(RecordError::WrongAccount);
        }
        if self.version != newest.version {
            return Err(RecordError::InvalidJoinState);
        }
        let active: BTreeSet<KeyBytes> = self
            .devices
            .active()
            .iter()
            .map(|(_, key)| key.serialize())
            .collect();
        let mut pairs = ReloadPairs {
            allowed: Vec::new(),
            pinned: Vec::new(),
        };
        for (key_bytes, entry) in self
            .devices
            .entries
            .iter()
            .filter(|(_, entry)| !entry.is_revoked())
        {
            let listed_the_same = newest.devices.entries.get(key_bytes).is_some_and(|listed| {
                listed.state == EntryState::Listed && listed.device_id == entry.device_id
            });
            let pair = (entry.device_id, entry.key);
            if active.contains(key_bytes) && listed_the_same {
                pairs.allowed.push(pair);
            } else {
                pairs.pinned.push(pair);
            }
        }
        Ok(pairs)
    }

    /// Whether `self`, a rebuilt list, admits no more than `joined`, the list
    /// it replaces: same account and version; a floor and a count at least
    /// those of `joined` (a lower floor revokes less, spec §3.10.4 point 7);
    /// every key of `joined` held under the same id and the same `added_at`
    /// (another `added_at` changes what a later floor revokes), a revoked key
    /// still revoked, a listed key listed or pinned, a pinned key pinned or
    /// revoked; every key `joined` lacks revoked; and the active pairs of
    /// `self` among those of `joined`. Never an equality: the reload may pin a
    /// listed key.
    #[must_use]
    pub fn admits_no_more_than(&self, joined: &Self) -> bool {
        if self.account_id != joined.account_id || self.version != joined.version {
            return false;
        }
        let (kept, held) = (self.devices.checkpoint, joined.devices.checkpoint);
        let keeps_the_checkpoint =
            kept.floor >= held.floor && kept.compacted_count >= held.compacted_count;
        let keeps_every_key = joined.devices.entries.iter().all(|(key_bytes, held)| {
            self.devices.entries.get(key_bytes).is_some_and(|kept| {
                kept.device_id == held.device_id
                    && kept.added_at == held.added_at
                    && admits_state(held.state, kept.state)
            })
        });
        let adds_no_live_key = self.devices.entries.iter().all(|(key_bytes, kept)| {
            kept.is_revoked() || joined.devices.entries.contains_key(key_bytes)
        });
        let joined_active: BTreeSet<(DeviceId, KeyBytes)> = active_pairs(&joined.devices);
        let adds_no_active_pair = active_pairs(&self.devices).is_subset(&joined_active);
        keeps_the_checkpoint && keeps_every_key && adds_no_live_key && adds_no_active_pair
    }

    /// How many entries the list holds against
    /// [`MAX_DEVICE_ENTRIES`](pigeon_proto::identity_records::MAX_DEVICE_ENTRIES):
    /// every entry, pins included, so a reload frees no room.
    #[must_use]
    pub fn held_entry_count(&self) -> usize {
        self.devices.entries.len()
    }

    /// `devices` under the account, version and extras of `self`: the one way
    /// the stale step, the trusted revocations and the reload build a list
    /// from one they hold.
    pub(super) fn with_devices(&self, devices: DeviceSet) -> Self {
        Self {
            account_id: self.account_id,
            version: self.version,
            devices,
            extras: self.extras.clone(),
        }
    }
}

/// Whether a key `joined` holds in state `held` may be in state `kept` after
/// a reload.
const fn admits_state(held: EntryState, kept: EntryState) -> bool {
    matches!(
        (held, kept),
        (EntryState::Revoked, EntryState::Revoked)
            | (EntryState::Listed, EntryState::Listed | EntryState::Pinned)
            | (EntryState::Pinned, EntryState::Pinned | EntryState::Revoked)
    )
}

/// The active pairs of `devices`, by id and key bytes.
fn active_pairs(devices: &DeviceSet) -> BTreeSet<(DeviceId, KeyBytes)> {
    devices
        .active()
        .into_iter()
        .map(|(device_id, key)| (device_id, key.serialize()))
        .collect()
}

/// The one view through which the tombstone rule (`new_tombstones`,
/// `with_tombstones`, `HeldStates`) reads a set that may hold pins (ADR 0011
/// section 2.6, merge list, points 6.2 and 6.3): a pin is read as listed, so
/// it counts for the room and a tombstone of a pinned key is new; after the
/// tombstones are applied, every pinned key that is not revoked is pinned
/// again, so no step through this view lifts a pin. Every site that applies
/// tombstones to a held set uses it: the cap fallback, the stale step (its
/// "nothing new" check included) and the `CONFLICT` lesson of a node, the
/// trusted revocations and the reload. The revocations of a received set are
/// read through [`DeviceSet::revocations_for`], so the ones its floor implies
/// count (spec §3.10.4 point 7.6), and a lesson keeps the result canonical
/// under the larger checkpoint.
pub(in crate::identity_records) struct PinnedView<'set> {
    /// The held set.
    devices: &'set DeviceSet,
    /// The entries, pins as listed.
    records: Vec<DeviceEntry>,
    /// The keys that are pinned.
    pinned: BTreeSet<KeyBytes>,
}

impl<'set> PinnedView<'set> {
    /// The view of `devices`.
    pub(in crate::identity_records) fn of(devices: &'set DeviceSet) -> Self {
        let records = devices
            .entries
            .values()
            .copied()
            .map(record_with_pins_listed)
            .collect();
        let pinned = devices
            .entries
            .iter()
            .filter(|(_, entry)| entry.is_pinned())
            .map(|(key_bytes, _)| *key_bytes)
            .collect();
        Self {
            devices,
            records,
            pinned,
        }
    }

    /// The revocations of `received` that are new for this set, a pinned key
    /// read as listed (so its tombstone is new), in ascending key order.
    pub(in crate::identity_records) fn new_tombstones(
        &self,
        received: &DeviceSet,
    ) -> Vec<DeviceEntry> {
        new_tombstones(&self.records, &received.revocations_for(self.devices))
    }

    /// The new revocations of `received` for this set and the set with them
    /// applied ([`Self::learned`]).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::applied`].
    pub(in crate::identity_records) fn learn(
        &self,
        received: &DeviceSet,
    ) -> Result<(Vec<DeviceEntry>, DeviceSet), RecordError> {
        let tombstones = self.new_tombstones(received);
        let devices = self.learned(&tombstones, received)?;
        Ok((tombstones, devices))
    }

    /// The set with `tombstones` (the new revocations of `received`) applied,
    /// pins kept, under the larger floor and count of the two sets and
    /// canonical under that floor (spec §3.10.4 point 7.6).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::applied`].
    pub(in crate::identity_records) fn learned(
        &self,
        tombstones: &[DeviceEntry],
        received: &DeviceSet,
    ) -> Result<DeviceSet, RecordError> {
        let checkpoint = self.devices.checkpoint.joined(received.checkpoint);
        self.applied_under(tombstones, checkpoint)
    }

    /// The set with `tombstones` applied under its own checkpoint, every
    /// pinned key that is not revoked pinned again.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] if the result passes the cap;
    /// [`RecordError::Internal`] if the result lacks a pinned key (the
    /// tombstone rule never drops a key, so this is a broken invariant).
    pub(super) fn applied(&self, tombstones: &[DeviceEntry]) -> Result<DeviceSet, RecordError> {
        self.applied_under(tombstones, self.devices.checkpoint)
    }

    /// The body of [`Self::applied`] and [`Self::learned`].
    fn applied_under(
        &self,
        tombstones: &[DeviceEntry],
        checkpoint: Checkpoint,
    ) -> Result<DeviceSet, RecordError> {
        let mut devices =
            DeviceSet::from_entries(&with_tombstones(&self.records, tombstones)?, checkpoint)?;
        for key_bytes in &self.pinned {
            let entry: &mut Entry = devices
                .entries
                .get_mut(key_bytes)
                .ok_or(RecordError::Internal)?;
            if entry.state == EntryState::Listed {
                entry.state = EntryState::Pinned;
            }
        }
        Ok(devices.canonical())
    }
}

/// The record entry of `entry` with a pin read as listed.
fn record_with_pins_listed(entry: Entry) -> DeviceEntry {
    DeviceEntry {
        auth_public_key: entry.key.serialize(),
        device_id: entry.device_id.get(),
        state: if entry.is_revoked() {
            DeviceState::Revoked
        } else {
            DeviceState::Listed
        },
        added_at: entry.added_at,
    }
}
