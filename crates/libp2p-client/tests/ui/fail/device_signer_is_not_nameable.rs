// SPDX-License-Identifier: AGPL-3.0-only
//! The holder of the device key cannot be named (E0603, one error: the path is right and closed).
use pigeon_sdk::profile::capability::device_signer::DeviceSigner;

fn main() {
    let _ = size_of::<DeviceSigner>();
}
