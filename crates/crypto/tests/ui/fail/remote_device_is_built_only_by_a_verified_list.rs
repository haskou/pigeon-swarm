// SPDX-License-Identifier: AGPL-3.0-only
// PS-483 (ADR 0011 section 2.6, R3): the entry that confirms a session comes from a
// verified `DeviceList`: there is no constructor or default. The struct expression is
// `remote_device_fields_are_private.rs`, because rustc stops before privacy here.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::RemoteDevice;

fn main() {
    fn built(account_id: AccountId, device_id: DeviceId, key: DeviceAuthPublicKey) -> RemoteDevice {
        RemoteDevice::new(account_id, device_id, key)
    }
    fn from_nothing() -> RemoteDevice {
        RemoteDevice::default()
    }
    let _ = (built, from_nothing);
}
