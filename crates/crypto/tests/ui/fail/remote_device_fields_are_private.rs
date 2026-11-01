// SPDX-License-Identifier: AGPL-3.0-only
// PS-483 (ADR 0011 section 2.6, R3): the entry that confirms a session comes from a
// verified `DeviceList`: its fields are private, so no struct expression builds one.
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_records::device_list::RemoteDevice;

fn main() {
    fn literal(account_id: AccountId, device_id: DeviceId, key: DeviceAuthPublicKey) -> RemoteDevice {
        RemoteDevice {
            account_id,
            device_id,
            key,
        }
    }
    let _ = literal;
}
