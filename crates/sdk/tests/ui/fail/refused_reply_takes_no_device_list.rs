// SPDX-License-Identifier: AGPL-3.0-only
//! The reply of kind "refused" runs no R3 and takes no list: it is sealed on
//! the list the provisioning carried (card PS-730).
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_sdk::linking::AcceptedProvisioning;

fn probe(provisioning: &mut AcceptedProvisioning, list: &VerifiedDeviceList) {
    let _ = provisioning.seal_refused_reply(list);
}

fn main() {}
