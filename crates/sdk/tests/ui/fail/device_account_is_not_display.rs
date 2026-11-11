// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a device has no `Display` (E0277).
use pigeon_sdk::DeviceAccount;

fn probe(handle: &DeviceAccount) -> String {
    format!("{handle}")
}

fn main() {}
