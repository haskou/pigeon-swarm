// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers of the sessions table tests: a device of the account of `SEED`, its session address and the stored row reader.

use super::Profile;
use pigeon_crypto::identity_records::device_list::RemoteDevice;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::sessions::row_name;

pub(crate) const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// A device of the account of `SEED` with a fresh key, as a contact reads it
/// from the verified `DeviceList`.
pub(crate) fn device(id: u8) -> RemoteDevice {
    crate::shared::remote_device(SEED, id, pigeon_crypto::mothers::device_auth_public_key())
}

pub(crate) fn address(device: &RemoteDevice) -> SessionRecordAddress {
    SessionRecordAddress::of(device).unwrap()
}

pub(crate) fn stored(profile: &Profile, address: &SessionRecordAddress) -> Option<Vec<u8>> {
    profile
        .database
        .get(&row_name(address))
        .unwrap()
        .map(|bytes| bytes.to_vec())
}
