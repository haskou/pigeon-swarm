// SPDX-License-Identifier: AGPL-3.0-only
//! A `RemovalPreview` cannot be built with a struct expression: its fields are
//! private, so only `RecoveryCandidate::preview_stuck_publication` makes one,
//! from the profile it is about. A caller cannot name an account, a key or a
//! count of its own, so the exit never runs on data the user did not confirm
//! (card PS-1098).
use pigeon_crypto::device::DeviceId;
use pigeon_sdk::recovery::RemovalPreview;

fn probe() -> RemovalPreview {
    RemovalPreview {
        device_id: DeviceId::new(1).unwrap(),
    }
}

fn main() {}
