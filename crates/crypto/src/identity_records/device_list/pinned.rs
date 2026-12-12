// SPDX-License-Identifier: AGPL-3.0-only
//! The one view through which the tombstone rule reads a set that may hold
//! pins (`reload`): the stale step, the cap fallback, the trusted revocations
//! and the reload all apply tombstones through it.

use std::collections::BTreeSet;

use pigeon_proto::identity_records::{DeviceEntry, DeviceState};

use super::DeviceSet;
use super::checkpoint::Checkpoint;
use super::entry::{Entry, EntryState, KeyBytes};
use crate::error::RecordError;
use crate::identity_records::device_join::stale::{new_tombstones, with_tombstones};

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
