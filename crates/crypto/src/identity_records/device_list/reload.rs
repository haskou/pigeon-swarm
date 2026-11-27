// SPDX-License-Identifier: AGPL-3.0-only
//! The reload of a contact's list after a restart: which pairs a verifier
//! keeps as listed and which it pins ([`VerifiedDeviceList::reload_pairs`]),
//! the check that a rebuilt list admits no more than the list it replaces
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

use std::collections::BTreeSet;

use pigeon_proto::identity_records::{DeviceEntry, DeviceState};

use super::entry::{Entry, EntryState, KeyBytes};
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
            .0
            .iter()
            .filter(|(_, entry)| !entry.is_revoked())
        {
            let listed_the_same = newest.devices.0.get(key_bytes).is_some_and(|listed| {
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
    /// it replaces: same account and version; every key of `joined` held under
    /// the same id, a revoked key still revoked, a listed key listed or
    /// pinned, a pinned key pinned or revoked; every key `joined` lacks
    /// revoked; and the active pairs of `self` among those of `joined`. Never
    /// an equality: the reload may pin a listed key.
    #[must_use]
    pub fn admits_no_more_than(&self, joined: &Self) -> bool {
        if self.account_id != joined.account_id || self.version != joined.version {
            return false;
        }
        let keeps_every_key = joined.devices.0.iter().all(|(key_bytes, held)| {
            self.devices.0.get(key_bytes).is_some_and(|kept| {
                kept.device_id == held.device_id && admits_state(held.state, kept.state)
            })
        });
        let adds_no_live_key =
            self.devices.0.iter().all(|(key_bytes, kept)| {
                kept.is_revoked() || joined.devices.0.contains_key(key_bytes)
            });
        let joined_active: BTreeSet<(DeviceId, KeyBytes)> = active_pairs(&joined.devices);
        let adds_no_active_pair = active_pairs(&self.devices).is_subset(&joined_active);
        keeps_every_key && adds_no_live_key && adds_no_active_pair
    }

    /// How many entries the list holds against
    /// [`MAX_DEVICE_ENTRIES`](pigeon_proto::identity_records::MAX_DEVICE_ENTRIES):
    /// every entry, pins included, so a reload frees no room.
    #[must_use]
    pub fn held_entry_count(&self) -> usize {
        self.devices.0.len()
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
/// tombstones to a set that may hold pins uses it, on the held and on the
/// received side: the cap fallback, the stale step (its "nothing new" check
/// included), the trusted revocations and the reload.
pub(super) struct PinnedView {
    /// The entries, pins as listed.
    records: Vec<DeviceEntry>,
    /// The keys that are pinned.
    pinned: BTreeSet<KeyBytes>,
}

impl PinnedView {
    /// The view of `devices`.
    pub(super) fn of(devices: &DeviceSet) -> Self {
        let records = devices
            .0
            .values()
            .copied()
            .map(record_with_pins_listed)
            .collect();
        let pinned = devices
            .0
            .iter()
            .filter(|(_, entry)| entry.is_pinned())
            .map(|(key_bytes, _)| *key_bytes)
            .collect();
        Self { records, pinned }
    }

    /// The entries, pins as listed: the input of the tombstone rule when the
    /// set is the received side.
    pub(super) fn records(&self) -> &[DeviceEntry] {
        &self.records
    }

    /// The tombstones of `received` that are new for this set, a pinned key
    /// read as listed (so its tombstone is new).
    pub(super) fn new_tombstones(&self, received: &[DeviceEntry]) -> Vec<DeviceEntry> {
        new_tombstones(&self.records, received)
    }

    /// The new tombstones of `received` for this set and the set with them
    /// applied, pins kept (module documentation of `PinnedView`).
    ///
    /// # Errors
    ///
    /// The errors of [`Self::applied`].
    pub(super) fn learn(
        &self,
        received: &[DeviceEntry],
    ) -> Result<(Vec<DeviceEntry>, DeviceSet), RecordError> {
        let tombstones = self.new_tombstones(received);
        let devices = self.applied(&tombstones)?;
        Ok((tombstones, devices))
    }

    /// The set with `tombstones` applied, every pinned key that is not revoked
    /// pinned again.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] if the result passes the cap;
    /// [`RecordError::Internal`] if the result lacks a pinned key (the
    /// tombstone rule never drops a key, so this is a broken invariant).
    pub(super) fn applied(&self, tombstones: &[DeviceEntry]) -> Result<DeviceSet, RecordError> {
        let mut devices = DeviceSet::from_entries(&with_tombstones(&self.records, tombstones)?)?;
        for key_bytes in &self.pinned {
            let entry: &mut Entry = devices.0.get_mut(key_bytes).ok_or(RecordError::Internal)?;
            if entry.state == EntryState::Listed {
                entry.state = EntryState::Pinned;
            }
        }
        Ok(devices)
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
    }
}
