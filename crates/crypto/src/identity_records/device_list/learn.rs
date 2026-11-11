// SPDX-License-Identifier: AGPL-3.0-only
//! The stale step of a verifier that holds a list
//! ([`VerifiedDeviceList::learn_from_stale`]): the steps in the order of its
//! documentation. The tombstone rule is the node's (`new_tombstones`,
//! `with_tombstones`), not a copy of it, read through the one view of
//! `reload` (a held list may hold pins: a tombstone of a pinned key is new, and
//! no other pin is lifted).

use pigeon_proto::identity_records::{DeviceEntry, DeviceList, DeviceState};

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
    let received = DeviceSet::from_entries(&signed.fields.devices)?;
    if signed.fields.account_id != *keys.account_id.as_bytes() {
        return Err(RecordError::WrongAccount);
    }
    if signed.fields.version > held.version {
        return Ok(StaleListOutcome::NotStale);
    }
    // The check for "nothing new" and the result read one view, so a
    // tombstone of a pinned key is new on both.
    let view = PinnedView::of(&held.devices);
    let tombstones = view.new_tombstones(&received.entries());
    if tombstones.is_empty() {
        return Ok(StaleListOutcome::NothingNew);
    }
    verify_decoded(&signed, keys, None, None)?;
    let devices = view.applied(&tombstones)?;
    Ok(StaleListOutcome::Learned(held.with_devices(devices)))
}

/// See [`VerifiedDeviceList::with_trusted_revocations`].
pub(super) fn with_trusted_revocations(
    held: &VerifiedDeviceList,
    revoked: &[(DeviceId, DeviceAuthPublicKey)],
) -> Result<VerifiedDeviceList, RecordError> {
    let tombstones: Vec<DeviceEntry> = revoked
        .iter()
        .map(|(device_id, key)| DeviceEntry {
            auth_public_key: key.serialize(),
            device_id: device_id.get(),
            state: DeviceState::Revoked,
        })
        .collect();
    let devices = PinnedView::of(&held.devices).applied(&tombstones)?;
    Ok(held.with_devices(devices))
}
