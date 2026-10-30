// SPDX-License-Identifier: AGPL-3.0-only
//! A verified `DeviceList` is not the token: the list the provisioning carried,
//! or any cached one, cannot stand in for the one R3 just fetched (card PS-730).
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, identity_records::device_list::VerifiedDeviceList,
    write_grant::WriteGrant,
};
use pigeon_sdk::linking::AcceptedProvisioning;

fn probe(
    provisioning: &mut AcceptedProvisioning,
    list: &VerifiedDeviceList,
    device_key: &DeviceAuthPublicKey,
    grants: &[WriteGrant],
) {
    let _ = provisioning.seal_confirmed_reply(list, device_key, grants);
}

fn main() {}
