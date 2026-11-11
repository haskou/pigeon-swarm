// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a device derives no identity private key (E0624): the key
//! signs the own `DeviceList`, and that gate is in the SDK operation.
use pigeon_sdk::DeviceAccount;

fn probe(handle: &DeviceAccount) {
    let _ = handle.identity();
}

fn main() {}
