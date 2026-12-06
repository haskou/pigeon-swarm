// SPDX-License-Identifier: AGPL-3.0-only
//! The stale step of a verifier that holds a list
//! ([`VerifiedDeviceList::learn_from_stale`]): the steps in the order of its
//! documentation. The tombstone rule is the node's (`new_tombstones`,
//! `with_tombstones`), not a copy of it, read through the one view of
//! `reload` (a held list may hold pins: a tombstone of a pinned key is new, and
//! no other pin is lifted), with the revocations a floor implies (spec §3.10.4
//! point 7.6).

use pigeon_proto::identity_records::{DeviceEntry, DeviceList, DeviceState};

use super::entry::UNSIGNED_ADDED_AT;
use super::reload::PinnedView;
use super::{DeviceSet, StaleListOutcome, VerifiedDeviceList};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::{AccountKeys, RecordCodec, verify_decoded};

/// See [`VerifiedDeviceList::learn_from_stale`].
pub(super) fn learn_from_stale(
    bytes: &[u8],
    keys: &AccountKeys,
    held: &VerifiedDeviceList,
) -> Result<StaleListOutcome, RecordError> {
    if held.account_id != keys.account_id {
        return Err(RecordError::WrongAccount);
    }
    let signed = <DeviceList as RecordCodec>::decode(bytes)?;
    let received = DeviceSet::from_list(&signed.fields)?;
    if signed.fields.account_id != *keys.account_id.as_bytes() {
        return Err(RecordError::WrongAccount);
    }
    if signed.fields.version > held.version {
        return Ok(StaleListOutcome::NotStale);
    }
    // The check for "nothing new" and the result read one view, so a
    // tombstone of a pinned key is new on both.
    let view = PinnedView::of(&held.devices);
    let tombstones = view.new_tombstones(&received);
    if tombstones.is_empty() {
        return Ok(StaleListOutcome::NothingNew);
    }
    verify_decoded(&signed, keys, None, None)?;
    let devices = view.learned(&tombstones, &received)?;
    Ok(StaleListOutcome::Learned(held.with_devices(devices)))
}

/// See [`VerifiedDeviceList::with_trusted_revocations`].
pub(super) fn with_trusted_revocations(
    held: &VerifiedDeviceList,
    revoked: &[(DeviceId, DeviceAuthPublicKey)],
) -> Result<VerifiedDeviceList, RecordError> {
    let tombstones = stored_tombstones(revoked, |key| {
        held.devices.added_at(key).unwrap_or(UNSIGNED_ADDED_AT)
    });
    let devices = PinnedView::of(&held.devices).applied(&tombstones)?;
    Ok(held.with_devices(devices))
}

/// The tombstones of revocations a verifier stored, each with the `added_at`
/// that `added_at` gives its key (for a key nothing gives one,
/// [`UNSIGNED_ADDED_AT`]: then no floor drops it, spec §3.10.4 point 7.7).
pub(super) fn stored_tombstones(
    revoked: &[(DeviceId, DeviceAuthPublicKey)],
    added_at: impl Fn(&DeviceAuthPublicKey) -> u64,
) -> Vec<DeviceEntry> {
    revoked
        .iter()
        .map(|(device_id, key)| DeviceEntry {
            auth_public_key: key.serialize(),
            device_id: device_id.get(),
            state: DeviceState::Revoked,
            added_at: added_at(key),
        })
        .collect()
}
