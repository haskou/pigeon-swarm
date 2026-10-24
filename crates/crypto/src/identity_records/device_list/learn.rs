// SPDX-License-Identifier: AGPL-3.0-only
//! The stale step of a verifier that holds a list
//! ([`VerifiedDeviceList::learn_from_stale`]): the steps in the order of its
//! documentation. The tombstone rule is the node's (`new_tombstones`,
//! `with_tombstones`), not a copy of it.

use pigeon_proto::identity_records::{DeviceEntry, DeviceList, DeviceState};

use super::{DeviceSet, StaleListOutcome, VerifiedDeviceList};
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::RecordError;
use crate::identity_records::device_join::stale::{new_tombstones, with_tombstones};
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
    let held_entries = held.devices.entries();
    let tombstones = new_tombstones(&held_entries, &received.entries());
    if tombstones.is_empty() {
        return Ok(StaleListOutcome::NothingNew);
    }
    verify_decoded(&signed, keys, None, None)?;
    let devices = DeviceSet::from_entries(&with_tombstones(&held_entries, &tombstones)?)?;
    Ok(StaleListOutcome::Learned(VerifiedDeviceList::stored(
        held.account_id,
        held.version,
        devices,
    )))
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
    let devices = DeviceSet::from_entries(&with_tombstones(&held.devices.entries(), &tombstones)?)?;
    Ok(VerifiedDeviceList::stored(
        held.account_id,
        held.version,
        devices,
    ))
}
