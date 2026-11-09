// SPDX-License-Identifier: AGPL-3.0-only
//! The held entry count of a [`VerifiedDeviceList`]: how many entries the
//! holder's own state counts against the cap, so a reload cannot free room
//! (ADR 0011 section 2.6, merge list, points 4, 5 and 6.3;
//! [`MAX_DEVICE_ENTRIES`], producer decision PS-020).
//!
//! A reload (`restricted_to_allowed_pairs`) can hold fewer entries than the
//! state it replaced. Without a floor, a fork list that arrives after a
//! restart would find room that the held state refused, and could make a key
//! the held state dropped, or a new device, active. The list therefore carries
//! `freed_entries`: the entries its holder had and its list no longer has.
//! The cap decision of a join counts them, and no join or stale step lowers
//! the count. A reload (`restricted_to_allowed_pairs`) drops entries, so the
//! count falls by the entries it dropped; the freed entries of the held list
//! are carried (ADR 0011 section 2.6, merge list, point 5). Nothing is signed or
//! hashed over the count and it is in no wire format.
//!
//! **Invariant A:** `entries + freed_entries <= MAX_DEVICE_ENTRIES` on every
//! value, so one state has one count. A site that adds entries clamps the
//! freed entries to the room left (`carried_freed_entries`).
//!
//! The field is private and has no setter that lowers it. The only writers are
//! this module's raising constructor, the carry helper that `learn`, `allowed`
//! and the join call, and the join of the `merge` module. A list that
//! `DeviceListJoin` or the stored-parts constructor makes carries no freed
//! entries; the single caller that must raise a loaded list is closed by the
//! card that stores the count.

use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;

use super::{DeviceSet, VerifiedDeviceList};
use crate::error::RecordError;

/// The freed entries that fit beside `entry_count` entries under
/// [`MAX_DEVICE_ENTRIES`]: `freed_entries` clamped to the room left (invariant
/// A of the module documentation).
pub(super) const fn carried_freed_entries(freed_entries: usize, entry_count: usize) -> usize {
    let room = MAX_DEVICE_ENTRIES.saturating_sub(entry_count);
    if freed_entries < room {
        freed_entries
    } else {
        room
    }
}

impl VerifiedDeviceList {
    /// How many entries the holder's state counts against
    /// [`MAX_DEVICE_ENTRIES`]: the entries of the list plus the entries a
    /// reload freed. Never above the cap, and never lowered by any operation
    /// of this type except [`Self::restricted_to_allowed_pairs`], which drops
    /// entries: the count falls by the entries it dropped and carries the freed
    /// entries of the held list.
    #[must_use]
    pub fn held_entry_count(&self) -> usize {
        self.devices.0.len() + self.freed_entries
    }

    /// The same list holding `count` entries against the cap, for a verifier
    /// that stored the count of its earlier state and reloads it after a
    /// restart. It only raises: the account, version and devices are kept.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceListFull`] if `count` is above
    /// [`MAX_DEVICE_ENTRIES`]; [`RecordError::InvalidJoinState`] if `count` is
    /// below [`Self::held_entry_count`] of `self` (a stored count that cannot
    /// belong to this list). Nothing is changed on error.
    pub fn with_held_entry_count(&self, count: usize) -> Result<Self, RecordError> {
        if count > MAX_DEVICE_ENTRIES {
            return Err(RecordError::DeviceListFull);
        }
        if count < self.held_entry_count() {
            return Err(RecordError::InvalidJoinState);
        }
        let freed_entries = count
            .checked_sub(self.devices.0.len())
            .ok_or(RecordError::InvalidJoinState)?;
        Ok(Self {
            freed_entries,
            ..self.clone()
        })
    }

    /// `devices` under the account and version of `self`, with the freed
    /// entries of `self` carried (clamped, invariant A). The one way the
    /// stale step, the trusted revocations and the reload build a list from
    /// one they hold.
    pub(super) fn with_devices_keeping_room(&self, devices: DeviceSet) -> Self {
        let freed_entries = carried_freed_entries(self.freed_entries, devices.0.len());
        Self {
            account_id: self.account_id,
            version: self.version,
            devices,
            freed_entries,
        }
    }
}
