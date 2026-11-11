// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a device lends no core account (E0624): a core account derives
//! every key.
use pigeon_sdk::DeviceAccount;

fn probe(handle: &DeviceAccount) {
    let _ = handle.account();
}

fn main() {}
