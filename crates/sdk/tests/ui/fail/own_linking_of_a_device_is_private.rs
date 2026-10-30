// SPDX-License-Identifier: AGPL-3.0-only
//! A caller cannot wrap a device it holds into an `OwnLinking`, which would
//! make a second state for the device (card PS-730).
use pigeon_sdk::linking::{ExistingDevice, OwnLinking};

fn probe(device: ExistingDevice) {
    let _ = OwnLinking::of_device(device);
}

fn main() {}
