// SPDX-License-Identifier: AGPL-3.0-only
//! The reload of a stored contact list: [`VerifiedDeviceList::restricted_to_allowed_pairs`]
//! keeps only the device pairs the caller allows as listed, pins the pairs it
//! names as pinned (`reload`), and adds the revocations the verifier already
//! holds, all under the checkpoint it stored, so a reload can hold back a
//! listed key (a revoked device's replacement, a standby key) without ever
//! dropping a tombstone, freeing room or losing a floor.
//!
//! The tombstone rule is the node's (`new_tombstones`, `with_tombstones`),
//! not a copy of it, read through the one view of `reload`, exactly as in
//! `learn`.

use std::collections::BTreeMap;

use super::entry::{Entry, EntryState};
use super::learn::stored_tombstones;
use super::pinned::PinnedView;
use super::reload::{StoredCheckpoint, StoredReloadState};
use super::{DeviceSet, VerifiedDeviceList};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;

impl VerifiedDeviceList {
    /// The held list reduced to the allowed device pairs of `state` as listed
    /// and its pinned pairs as pins, with its revoked entries applied and then
    /// the list's own tombstones kept while there is room, under the
    /// checkpoint `state` stored: the list a verifier rebuilds from its
    /// profile (the pairs of [`Self::reload_pairs`], the revocations and the
    /// checkpoint it stored) after a reload. Every key takes the `added_at` of
    /// the checkpoint ([`StoredCheckpoint`]),
    /// and the result the larger floor and count of the checkpoint and `self`.
    ///
    /// The result holds, in this order: (1) the allowed pairs as listed
    /// entries and the pinned pairs as pins under the id given (pins may
    /// share ids with each other and with an allowed pair); (2) the revoked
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
    /// **No signature is checked: the state is what the verifier's own
    /// profile stored (SQLCipher-protected) after a verified list.** Only the
    /// store can make a state from its rows and only a verified joined list
    /// can derive one ([`StoredReloadState`]), so no caller can name a set of
    /// its own. The result is a [`VerifiedDeviceList`], never a signer's own
    /// list (`VerifiedOwnList`): no key is taken and nothing is signed.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] if `state` belongs to another account;
    /// [`RecordError::UnknownDevice`] if `state` holds no guard, an allowed
    /// pair is not listed (not pinned) by `self` under exactly that id, or
    /// `self` revokes the key of a pinned pair; [`RecordError::DeviceListFull`]
    /// if the three sets together pass
    /// [`MAX_DEVICE_ENTRIES`](pigeon_proto::identity_records::MAX_DEVICE_ENTRIES):
    /// the result is refused, never truncated.
    pub fn restricted_to_allowed_pairs(
        &self,
        state: &StoredReloadState,
    ) -> Result<Self, RecordError> {
        if state.account_id() != &self.account_id {
            return Err(RecordError::WrongAccount);
        }
        let guard = state.guard().ok_or(RecordError::UnknownDevice)?;
        let (allowed, pinned) = (guard.allowed(), guard.pinned());
        let checkpoint = state.checkpoint();
        self.refuse_unknown(allowed, pinned)?;
        let stored = stored_tombstones(state.revocations().entries(), |key| {
            checkpoint.added_at_of(key, &self.devices)
        });
        // The pins are in the set before the stored entries are applied, so
        // the cap of `with_tombstones` counts them (no room is freed).
        let kept = kept_entries(&self.devices, allowed, pinned, checkpoint);
        let with_stored = PinnedView::of(&kept).applied(&stored)?;
        let (_, devices) = PinnedView::of(&with_stored).learn(&self.devices)?;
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
        let entry_of = |key: &DeviceAuthPublicKey| self.devices.entries.get(&key.serialize());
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
/// (their keys are disjoint, `refuse_repeats`), under the stored
/// `checkpoint` joined with `newest`'s, each with the `added_at` the
/// checkpoint gives it ([`StoredCheckpoint::added_at_of`]).
fn kept_entries(
    newest: &DeviceSet,
    allowed: &[(DeviceId, DeviceAuthPublicKey)],
    pinned: &[(DeviceId, DeviceAuthPublicKey)],
    checkpoint: &StoredCheckpoint,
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
                added_at: checkpoint.added_at_of(key, newest),
            };
            (key.serialize(), entry)
        })
        .collect();
    DeviceSet {
        entries,
        checkpoint: checkpoint.joined_with(newest),
    }
}
