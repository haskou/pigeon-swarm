// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers of the sessions table tests: a device of the account of `SEED`, its session address and the stored row reader.

use super::Profile;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::sessions::row_name;

pub(crate) const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// A device of the account of `SEED` with a fresh key, as a contact reads it
/// from the verified `DeviceList`.
pub(crate) fn device(id: u8) -> RemoteDevice {
    let seed = Seed::from_provisioning(SEED).unwrap();
    let identity = seed.identity().unwrap();
    let identity_pq = seed.identity_pq().unwrap();
    let device_id = DeviceId::new(id).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            device_id,
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap(),
        )
        .unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let list = signer.device_list(1, &devices, &[]).unwrap();
    VerifiedDeviceList::verify(&list, signer.keys(), None)
        .unwrap()
        .active_device(device_id)
        .unwrap()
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
