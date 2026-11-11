// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a device is not `Clone`: there is one owner of the seed it
//! holds (E0599).
use pigeon_sdk::DeviceAccount;

fn probe(handle: DeviceAccount) -> (DeviceAccount, DeviceAccount) {
    (handle.clone(), handle)
}

fn main() {}
