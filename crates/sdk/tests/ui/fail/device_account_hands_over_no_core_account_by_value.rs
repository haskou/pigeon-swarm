// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a device does not give its core account up by value either: no
//! method does it (E0599).
use pigeon_sdk::DeviceAccount;

fn probe(handle: DeviceAccount) {
    let _ = handle.into_account();
}

fn main() {}
