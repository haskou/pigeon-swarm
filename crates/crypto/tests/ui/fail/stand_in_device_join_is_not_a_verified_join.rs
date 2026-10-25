// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity_records::device_join::stand_in::StandInDeviceJoin;
use pigeon_crypto::identity_records::device_join::DeviceListJoin;
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;

fn needs_join(_: &DeviceListJoin) {}
fn needs_verified_list(_: &VerifiedDeviceList) {}

fn main() {
    let stand_in = StandInDeviceJoin::typical().unwrap();
    // The stand-in is neither a join nor a verified list.
    needs_join(&stand_in);
    needs_verified_list(&stand_in);
    let _: DeviceListJoin = stand_in.clone();
    // It exposes no key, no holder and no join: its one operation returns `()`.
    let _ = stand_in.account_id();
    let _ = stand_in.devices();
    let _ = stand_in.active_device(DeviceId::new(1).unwrap());
    let _: Option<pigeon_crypto::identity_records::device_list::RemoteDevice> =
        stand_in.decode_and_look_up(DeviceId::new(1).unwrap()).unwrap();
    // It cannot be built from outside the module, nor from stored bytes.
    let _ = StandInDeviceJoin { bytes: vec![] };
    let _ = StandInDeviceJoin::from_bytes(&[]);
}
