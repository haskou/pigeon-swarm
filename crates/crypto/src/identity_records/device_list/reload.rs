// SPDX-License-Identifier: AGPL-3.0-only
//! The reload of a contact's list after a restart: which pairs a verifier keeps
//! as listed and which it pins ([`VerifiedDeviceList::reload_pairs`]), the
//! state it stores beside the newest list ([`StoredRevocations`],
//! [`StoredReloadState`], [`StoredCheckpoint`]) and the check that a rebuilt
//! list admits no more than the list it replaces
//! ([`VerifiedDeviceList::admits_no_more_than`]).
//!
//! A dropped live entry is kept as a pin (ADR 0011 section 2.6, merge list,
//! points 3 to 5), so no key the joined list kept from its id becomes active
//! after a restart: a pin counts for every cap, never holds its id, and is
//! lifted only by a newer joined list that lists the key live at or below the
//! pinned id. A revocation of a pinned key applies on every path. No pin is
//! signed, hashed or sent. The stored checkpoint keeps the floor, the count and
//! every `added_at` (spec section 3.10.4 points 7.1 and 7.7, row D22). Why pins
//! and their limits: ADR 0011 section 2.6.8, `device_list/reload.rs`.
//!
//! The stored sets are the one input of a rebuild that no signature covers: a
//! set that is smaller than the one the profile learned, or the set of another
//! account, would bring back a key that a stale step, the cap fallback, a floor
//! or a deleted contact revoked (ADR 0011 section 2.6.4 point 5). So each
//! carries its account and has two ways to be made: from the rows of the store
//! ([`StoredReloadState::from_store`], which needs the [`StoreCharter`] that
//! only `pigeon-store` can name) and from the two verified lists the profile
//! holds ([`VerifiedDeviceList::reload_state`]). Both run the same canonical
//! checks, once, here. ADR 0011 section 2.6.7 holds the layout the store reads.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use pigeon_proto::identity_records::{MAX_DEVICE_ENTRIES, MAX_DEVICE_ID, floor_covers};
use pigeon_store_charter::StoreCharter;

use super::checkpoint::{Checkpoint, never_lowers};
use super::entry::{EntryState, KeyBytes, UNSIGNED_ADDED_AT};
use super::{DeviceSet, VerifiedDeviceList};
use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;

/// A device key and the id it is held under.
type Pair = (DeviceId, DeviceAuthPublicKey);

/// Checks that `pairs` are strictly ascending by serialized key: one order,
/// no repeated key, so one set has one encoding.
///
/// # Errors
///
/// [`RecordError::DeviceKeyKnown`] for a repeated key;
/// [`RecordError::InvalidJoinState`] for any other order.
fn check_ascending(pairs: &[Pair]) -> Result<(), RecordError> {
    for pair in pairs.windows(2) {
        match pair[0].1.serialize().cmp(&pair[1].1.serialize()) {
            Ordering::Less => {}
            Ordering::Equal => return Err(RecordError::DeviceKeyKnown),
            Ordering::Greater => return Err(RecordError::InvalidJoinState),
        }
    }
    Ok(())
}

/// The pairs a verifier stores to rebuild a joined list from the newest list
/// it accepted ([`VerifiedDeviceList::reload_pairs`]). Each list is strictly
/// ascending by serialized key; the two hold disjoint keys. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReloadPairs {
    allowed: Vec<Pair>,
    pinned: Vec<Pair>,
}

impl ReloadPairs {
    /// The pairs of two lists in the stored form.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] for more than 127 allowed pairs (one
    /// per id) or more than [`MAX_DEVICE_ENTRIES`] pinned pairs;
    /// [`RecordError::DeviceIdTaken`] when two allowed pairs share an id;
    /// [`RecordError::DeviceKeyKnown`] for a repeated key within a list;
    /// [`RecordError::InvalidJoinState`] when a list is not in ascending key
    /// order.
    fn checked(allowed: Vec<Pair>, pinned: Vec<Pair>) -> Result<Self, RecordError> {
        if allowed.len() > usize::from(MAX_DEVICE_ID) || pinned.len() > MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        let mut ids = BTreeSet::new();
        for (device_id, _) in &allowed {
            if !ids.insert(device_id.get()) {
                return Err(RecordError::DeviceIdTaken(device_id.get()));
            }
        }
        check_ascending(&allowed)?;
        check_ascending(&pinned)?;
        Ok(Self { allowed, pinned })
    }

    /// The active pairs of the joined list that the newest list lists under
    /// the same id: they stay listed after the reload. One per id.
    #[must_use]
    pub fn allowed(&self) -> &[Pair] {
        &self.allowed
    }

    /// Every other live entry of the joined list, under the id the joined list
    /// holds it: it is pinned after the reload. Ids may repeat.
    #[must_use]
    pub fn pinned(&self) -> &[Pair] {
        &self.pinned
    }
}

/// The checkpoint a verifier stored of the list it joined: the floor, the
/// compacted count and the `added_at` of the keys it stores beside the newest
/// list (module documentation). A key without an entry takes the `added_at`
/// the newest list gives it, or none (then no floor drops or revokes it).
/// Made only as a part of a [`StoredReloadState`]. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredCheckpoint {
    checkpoint: Checkpoint,
    added_at: BTreeMap<KeyBytes, u64>,
}

impl StoredCheckpoint {
    /// The checkpoint of `floor`, `compacted_count` and `added_at`, one entry
    /// per key, for a state whose revoked keys are `revoked` and whose every
    /// held key (revoked, allowed or pinned) is in `held`.
    ///
    /// # Errors
    ///
    /// [`RecordError::InvalidJoinState`] for a floor of 0 with a count that is
    /// not 0 or the reverse, an `added_at` of 0, a held key without an entry,
    /// an entry for a key that is not held, or a revoked key whose `added_at`
    /// the floor covers (spec §3.10.4 points 7.1 and 7.7);
    /// [`RecordError::DeviceKeyKnown`] for a key with two entries.
    fn checked(
        floor: u64,
        compacted_count: u32,
        added_at: Vec<(DeviceAuthPublicKey, u64)>,
        revoked: &[Pair],
        held: &BTreeSet<KeyBytes>,
    ) -> Result<Self, RecordError> {
        let checkpoint =
            Checkpoint::stored(floor, compacted_count).ok_or(RecordError::InvalidJoinState)?;
        let mut by_key = BTreeMap::new();
        for (key, version) in added_at {
            if version == 0 {
                return Err(RecordError::InvalidJoinState);
            }
            if by_key.insert(key.serialize(), version).is_some() {
                return Err(RecordError::DeviceKeyKnown);
            }
        }
        // The held keys are pairwise different (`StoredReloadState::assemble`),
        // so with every one of them present, equal sizes mean no other key.
        let only_held =
            by_key.len() == held.len() && held.iter().all(|key| by_key.contains_key(key));
        let revoked_at_or_above_the_floor = revoked.iter().all(|(_, key)| {
            by_key
                .get(&key.serialize())
                .is_some_and(|at| !floor_covers(floor, *at))
        });
        if only_held && revoked_at_or_above_the_floor {
            Ok(Self {
                checkpoint,
                added_at: by_key,
            })
        } else {
            Err(RecordError::InvalidJoinState)
        }
    }

    /// The stored floor of the joined list; 0 when no compaction reached it.
    #[must_use]
    pub const fn floor(&self) -> u64 {
        self.checkpoint.floor
    }

    /// The stored compacted count of the joined list.
    #[must_use]
    pub const fn compacted_count(&self) -> u32 {
        self.checkpoint.compacted_count
    }

    /// The `added_at` stored for `key`, a revoked key or a reload pair; `None`
    /// for any other key.
    #[must_use]
    pub fn added_at(&self, key: &DeviceAuthPublicKey) -> Option<u64> {
        self.added_at.get(&key.serialize()).copied()
    }

    /// The `added_at` stored for `key`, else the one `newest` gives it, else
    /// none ([`UNSIGNED_ADDED_AT`]).
    pub(super) fn added_at_of(&self, key: &DeviceAuthPublicKey, newest: &DeviceSet) -> u64 {
        self.added_at(key)
            .or_else(|| newest.added_at(key))
            .unwrap_or(UNSIGNED_ADDED_AT)
    }

    /// The stored checkpoint joined with `newest`'s: never below either.
    pub(super) fn joined_with(&self, newest: &DeviceSet) -> Checkpoint {
        self.checkpoint.joined(newest.checkpoint)
    }
}

/// The revoked device keys a profile stored for one account's contact, each
/// with the id it was revoked under, strictly ascending by key, at most
/// [`MAX_DEVICE_ENTRIES`]. The account is part of the value: a rebuild refuses
/// the list of another account ([`RecordError::WrongAccount`]). Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredRevocations {
    account_id: AccountId,
    entries: Vec<Pair>,
}

impl StoredRevocations {
    /// The revoked set `entries` that the store read for `account_id`, in the
    /// stored form (strictly ascending by key).
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] for more than [`MAX_DEVICE_ENTRIES`]
    /// entries (nothing is trimmed); [`RecordError::DeviceKeyKnown`] for a
    /// repeated key; [`RecordError::InvalidJoinState`] when the entries are not
    /// in ascending key order.
    pub fn from_store(
        account_id: &AccountId,
        entries: Vec<(DeviceId, DeviceAuthPublicKey)>,
        _charter: &StoreCharter,
    ) -> Result<Self, RecordError> {
        Self::checked(*account_id, entries)
    }

    /// The one body of the checks of the set, for both ways to make one.
    fn checked(account_id: AccountId, entries: Vec<Pair>) -> Result<Self, RecordError> {
        if entries.len() > MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        check_ascending(&entries)?;
        Ok(Self {
            account_id,
            entries,
        })
    }

    /// The account the set belongs to.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The revoked entries, in ascending key order.
    #[must_use]
    pub fn entries(&self) -> &[Pair] {
        &self.entries
    }
}

/// Everything a profile stores beside the newest list of one account's contact
/// so that a restart rebuilds the joined list: the revoked set, the reload
/// guard when a plain rebuild is not enough, and the checkpoint. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StoredReloadState {
    revocations: StoredRevocations,
    guard: Option<ReloadPairs>,
    checkpoint: StoredCheckpoint,
}

impl StoredReloadState {
    /// The state the store read for `account_id`: the `revoked` set, the
    /// `guard` as `(allowed, pinned)` when the record holds one, the `floor`,
    /// the compacted count and the `added_at` of every held key.
    ///
    /// # Errors
    ///
    /// Those of [`StoredRevocations::from_store`] for the revoked set;
    /// [`RecordError::DeviceListFull`] for more than 127 allowed pairs, more
    /// than [`MAX_DEVICE_ENTRIES`] pinned pairs or more than that many
    /// entries in all; [`RecordError::InvalidJoinState`] for a guard list that
    /// is not in ascending key order, a floor of 0 with a count that is not
    /// 0 or the reverse, an `added_at` of 0, a held key without an entry, an
    /// entry for a key that is not held or a revoked key below the floor;
    /// [`RecordError::DeviceIdTaken`] for two allowed pairs under one id;
    /// [`RecordError::DeviceKeyKnown`] for a key repeated within a set, in two
    /// of the three sets or with two `added_at` entries.
    pub fn from_store(
        account_id: &AccountId,
        revoked: Vec<Pair>,
        guard: Option<(Vec<Pair>, Vec<Pair>)>,
        floor: u64,
        compacted_count: u32,
        added_at: Vec<(DeviceAuthPublicKey, u64)>,
        _charter: &StoreCharter,
    ) -> Result<Self, RecordError> {
        let revocations = StoredRevocations::checked(*account_id, revoked)?;
        let guard = guard
            .map(|(allowed, pinned)| ReloadPairs::checked(allowed, pinned))
            .transpose()?;
        Self::assemble(revocations, guard, floor, compacted_count, added_at)
    }

    /// The state of an account whose contact holds nothing yet: no revoked
    /// key, no guard, no floor and no count. Only the store, which holds the
    /// charter, starts a contact with it.
    #[must_use]
    pub const fn empty(account_id: &AccountId, _charter: &StoreCharter) -> Self {
        Self {
            revocations: StoredRevocations {
                account_id: *account_id,
                entries: Vec::new(),
            },
            guard: None,
            checkpoint: StoredCheckpoint {
                checkpoint: Checkpoint {
                    floor: 0,
                    compacted_count: 0,
                },
                added_at: BTreeMap::new(),
            },
        }
    }

    /// The one body of the checks across the three parts, for both ways to
    /// make a state: the keys of the three sets are pairwise different and at
    /// most [`MAX_DEVICE_ENTRIES`] in all, and the checkpoint holds exactly
    /// them.
    fn assemble(
        revocations: StoredRevocations,
        guard: Option<ReloadPairs>,
        floor: u64,
        compacted_count: u32,
        added_at: Vec<(DeviceAuthPublicKey, u64)>,
    ) -> Result<Self, RecordError> {
        let held: Vec<KeyBytes> = revocations
            .entries
            .iter()
            .chain(
                guard
                    .iter()
                    .flat_map(|pairs| pairs.allowed.iter().chain(&pairs.pinned)),
            )
            .map(|(_, key)| key.serialize())
            .collect();
        if held.len() > MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        let distinct: BTreeSet<KeyBytes> = held.iter().copied().collect();
        if distinct.len() != held.len() {
            return Err(RecordError::DeviceKeyKnown);
        }
        let checkpoint = StoredCheckpoint::checked(
            floor,
            compacted_count,
            added_at,
            &revocations.entries,
            &distinct,
        )?;
        Ok(Self {
            revocations,
            guard,
            checkpoint,
        })
    }

    /// The state `joined` needs, stored with the `revocations` and the `guard`
    /// it was derived with: its floor and count, and the `added_at` it gives
    /// each held key.
    ///
    /// # Errors
    ///
    /// [`RecordError::UnknownDevice`] for a held key `joined` does not hold,
    /// which a key taken from `joined` never is; those of [`Self::assemble`].
    fn of_joined(
        joined: &VerifiedDeviceList,
        revocations: StoredRevocations,
        guard: Option<ReloadPairs>,
    ) -> Result<Self, RecordError> {
        let held = revocations.entries.iter().chain(
            guard
                .iter()
                .flat_map(|pairs| pairs.allowed.iter().chain(&pairs.pinned)),
        );
        let added_at = held
            .map(|(_, key)| {
                joined
                    .devices
                    .added_at(key)
                    .map(|at| (*key, at))
                    .ok_or(RecordError::UnknownDevice)
            })
            .collect::<Result<_, _>>()?;
        let checkpoint = joined.devices.checkpoint;
        Self::assemble(
            revocations,
            guard,
            checkpoint.floor,
            checkpoint.compacted_count,
            added_at,
        )
    }

    /// The account the state belongs to.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.revocations.account_id
    }

    /// The revoked set.
    #[must_use]
    pub const fn revocations(&self) -> &StoredRevocations {
        &self.revocations
    }

    /// The reload guard; `None` when the plain rebuild of the newest list is
    /// the list the state was made from.
    #[must_use]
    pub const fn guard(&self) -> Option<&ReloadPairs> {
        self.guard.as_ref()
    }

    /// The checkpoint of the joined list.
    #[must_use]
    pub const fn checkpoint(&self) -> &StoredCheckpoint {
        &self.checkpoint
    }

    /// Whether `rebuilt` carries this state's checkpoint exactly: the same
    /// account, floor and count, and the same `added_at` for every held key.
    /// A rebuild that does not is not the list the state was made from.
    #[must_use]
    pub fn is_carried_by(&self, rebuilt: &VerifiedDeviceList) -> bool {
        let devices = &rebuilt.devices;
        rebuilt.account_id == self.revocations.account_id
            && devices.checkpoint.floor == self.checkpoint.checkpoint.floor
            && devices.checkpoint.compacted_count == self.checkpoint.checkpoint.compacted_count
            && self.checkpoint.added_at.iter().all(|(key, at)| {
                devices
                    .entries
                    .get(key)
                    .is_some_and(|entry| entry.added_at == *at)
            })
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

    /// The state to store for `self`, the joined list, beside `newest`, the
    /// newest list it accepted verified alone: the revoked set of `self`, the
    /// pairs of [`Self::reload_pairs`] and the checkpoint of `self`. The
    /// guard is part of the state only when the plain rebuild of `newest` with
    /// the revoked set fails or differs from the rebuild with the pairs (a
    /// standby key alone makes them differ): one state, one encoding. The
    /// only way to a state that no store row stands behind.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] if `newest` is another account's list;
    /// [`RecordError::InvalidJoinState`] if the versions differ (see
    /// [`Self::reload_pairs`]); the error of a rebuild that fails although
    /// the pairs come from `self` (never for a verified list); the errors of
    /// [`StoredReloadState::from_store`] for a state that does not hold its
    /// rules.
    pub fn reload_state(&self, newest: &Self) -> Result<StoredReloadState, RecordError> {
        let pairs = self.reload_pairs(newest)?;
        let revocations = StoredRevocations::checked(self.account_id, self.revoked_entries())?;
        let guarded = StoredReloadState::of_joined(self, revocations.clone(), Some(pairs))?;
        let restricted = newest.restricted_to_allowed_pairs(&guarded)?;
        let plain_is_enough = newest
            .with_trusted_revocations(&revocations)
            .is_ok_and(|plain| plain == restricted);
        if plain_is_enough {
            StoredReloadState::of_joined(self, revocations, None)
        } else {
            Ok(guarded)
        }
    }

    /// The revoked entries of the list, in ascending key order.
    fn revoked_entries(&self) -> Vec<Pair> {
        self.devices
            .entries
            .values()
            .filter(|entry| entry.is_revoked())
            .map(|entry| (entry.device_id, entry.key))
            .collect()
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
        let keeps_the_checkpoint = never_lowers(
            held.floor,
            held.compacted_count,
            kept.floor,
            kept.compacted_count,
        );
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

    /// How many entries the list holds against [`MAX_DEVICE_ENTRIES`]: every
    /// entry, pins included, so a reload frees no room.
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
