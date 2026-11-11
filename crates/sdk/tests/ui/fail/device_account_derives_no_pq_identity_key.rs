// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a device derives no post-quantum identity key either: it has
//! no such method at all (E0599).
use pigeon_sdk::DeviceAccount;

fn probe(handle: &DeviceAccount) {
    let _ = handle.identity_pq();
}

fn main() {}
