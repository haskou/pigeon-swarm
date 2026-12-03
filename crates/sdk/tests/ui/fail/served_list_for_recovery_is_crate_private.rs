// SPDX-License-Identifier: AGPL-3.0-only
//! `ServedDeviceList::for_recovery` takes the seed; it is private (E0624).
use pigeon_sdk::directory::ServedDeviceList;

fn probe() {
    let _ = ServedDeviceList::for_recovery;
}

fn main() {}
