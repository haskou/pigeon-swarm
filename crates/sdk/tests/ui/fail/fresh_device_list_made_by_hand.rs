// SPDX-License-Identifier: AGPL-3.0-only
//! The token cannot be made by hand: its field is private, and only the R3
//! fetch of the new device makes one (card PS-730).
use pigeon_crypto::identity_records::device_list::VerifiedDeviceList;
use pigeon_sdk::linking::FreshDeviceList;

fn probe(list: VerifiedDeviceList) {
    let _ = FreshDeviceList(list);
}

fn main() {}
