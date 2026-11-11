// SPDX-License-Identifier: AGPL-3.0-only
//! The reload of a stored contact list: [`VerifiedDeviceList::restricted_to_allowed_pairs`]
//! keeps only the device pairs the caller allows as listed, pins the pairs it
//! names as pinned (`reload`), and adds the revocations the verifier already
//! holds, so a reload can hold back a listed key (a revoked device's
//! replacement, a standby key) without ever dropping a tombstone or freeing
//! room.
//!
//! The tombstone rule is the node's (`new_tombstones`, `with_tombstones`),
//! not a copy of it, read through the one view of `reload`, exactly as in
//! `learn`.

use std::collections::{BTreeMap, BTreeSet};

use pigeon_proto::identity_records::{DeviceEntry, DeviceState};

use super::entry::{Entry, EntryState};
use super::reload::PinnedView;
use super::{DeviceSet, VerifiedDeviceList};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;

impl VerifiedDeviceList {
    /// The held list reduced to the `allowed` device pairs as listed and the
    /// `pinned` pairs as pins, with the stored `revoked` entries applied and
    /// then the list's own tombstones kept while there is room: the list a
    /// verifier rebuilds from its profile (the pairs of
    /// [`Self::reload_pairs`] and the revocations it stored) after a reload.
    ///
    /// The result holds, in this order: (1) the `allowed` pairs as listed
    /// entries and the `pinned` pairs as pins under the id given (pins may
    /// share ids with each other and with an allowed pair); (2) the `revoked`
    /// entries by the rule of [`Self::with_trusted_revocations`] (a key the
    /// result does not hold is added as revoked under the id given, and never
    /// becomes active); (3) the tombstones `self` already holds that (1) and
    /// (2) did not carry, in ascending key order, while the result has room
    /// under [`MAX_DEVICE_ENTRIES`](pigeon_proto::identity_records::MAX_DEVICE_ENTRIES)
    /// (pins count; the node's rule, so a revocation `self` holds is not
    /// forgotten by the reload unless the stored sets already fill the list).
    /// Every other key of `self` is dropped. The account and the version of
    /// `self` are kept.
    ///
    /// **No signature is checked: the caller vouches for the three sets.**
    /// They must be sets the verifier's own profile stored (SQLCipher-protected)
    /// after a verified list, never sets from the network or a peer. The
    /// result is a [`VerifiedDeviceList`], never a signer's own list
    /// (`VerifiedOwnList`): no key is taken and nothing is signed.
    ///
    /// # Errors
    ///
    /// [`RecordError::DeviceIdTaken`] if two allowed pairs share an id;
    /// [`RecordError::DeviceKeyKnown`] if a key is repeated within or across
    /// the three sets (one key has one state);
    /// [`RecordError::UnknownDevice`] if an allowed pair is not listed (not
    /// pinned) by `self` under exactly that id, or `self` revokes the key of
    /// a pinned pair; [`RecordError::DeviceListFull`] if the three sets
    /// together pass
    /// [`MAX_DEVICE_ENTRIES`](pigeon_proto::identity_records::MAX_DEVICE_ENTRIES):
    /// the result is refused, never truncated.
    pub fn restricted_to_allowed_pairs(
        &self,
        allowed: &[(DeviceId, DeviceAuthPublicKey)],
        pinned: &[(DeviceId, DeviceAuthPublicKey)],
        revoked: &[(DeviceId, DeviceAuthPublicKey)],
    ) -> Result<Self, RecordError> {
        refuse_repeats(allowed, pinned, revoked)?;
        self.refuse_unknown(allowed, pinned)?;
        let stored: Vec<DeviceEntry> = revoked
            .iter()
            .map(|(device_id, key)| DeviceEntry {
                auth_public_key: key.serialize(),
                device_id: device_id.get(),
                state: DeviceState::Revoked,
            })
            .collect();
        // The pins are in the set before the stored entries are applied, so
        // the cap of `with_tombstones` counts them (no room is freed).
        let with_stored = PinnedView::of(&kept_entries(allowed, pinned)).applied(&stored)?;
        let own = PinnedView::of(&self.devices);
        let (_, devices) = PinnedView::of(&with_stored).learn(own.records())?;
        Ok(self.with_devices(devices))
    }

    /// Refuses an allowed pair that `self` does not list (as listed, not
    /// pinned) under exactly that id, and a pinned pair whose key `self`
    /// revokes.
    fn refuse_unknown(
        &self,
        allowed: &[(DeviceId, DeviceAuthPublicKey)],
        pinned: &[(DeviceId, DeviceAuthPublicKey)],
    ) -> Result<(), RecordError> {
        let entry_of = |key: &DeviceAuthPublicKey| self.devices.0.get(&key.serialize());
        let allowed_listed = allowed.iter().all(|(device_id, key)| {
            entry_of(key).is_some_and(|entry| {
                entry.state == EntryState::Listed && entry.device_id == *device_id
            })
        });
        let pinned_not_revoked = pinned
            .iter()
            .all(|(_, key)| !entry_of(key).is_some_and(Entry::is_revoked));
        if allowed_listed && pinned_not_revoked {
            Ok(())
        } else {
            Err(RecordError::UnknownDevice)
        }
    }
}

/// The `allowed` pairs as listed entries and the `pinned` pairs as pins
/// (their keys are disjoint, `refuse_repeats`).
fn kept_entries(
    allowed: &[(DeviceId, DeviceAuthPublicKey)],
    pinned: &[(DeviceId, DeviceAuthPublicKey)],
) -> DeviceSet {
    let listed = allowed.iter().map(|pair| (pair, EntryState::Listed));
    let pins = pinned.iter().map(|pair| (pair, EntryState::Pinned));
    let entries: BTreeMap<_, _> = listed
        .chain(pins)
        .map(|((device_id, key), state)| {
            let entry = Entry {
                key: *key,
                device_id: *device_id,
                state,
            };
            (key.serialize(), entry)
        })
        .collect();
    DeviceSet(entries)
}

/// Refuses two allowed pairs under one id, and a key that appears twice in
/// the three sets, within one or across them.
fn refuse_repeats(
    allowed: &[(DeviceId, DeviceAuthPublicKey)],
    pinned: &[(DeviceId, DeviceAuthPublicKey)],
    revoked: &[(DeviceId, DeviceAuthPublicKey)],
) -> Result<(), RecordError> {
    let mut ids = BTreeSet::new();
    for (device_id, _) in allowed {
        if !ids.insert(device_id.get()) {
            return Err(RecordError::DeviceIdTaken(device_id.get()));
        }
    }
    let mut keys = BTreeSet::new();
    for (_, key) in allowed.iter().chain(pinned).chain(revoked) {
        if !keys.insert(key.serialize()) {
            return Err(RecordError::DeviceKeyKnown);
        }
    }
    Ok(())
}
