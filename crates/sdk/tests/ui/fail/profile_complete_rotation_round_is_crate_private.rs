// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::complete_rotation_round` ends a round of the rotation schedule; it is private (E0624).
use pigeon_sdk::Profile;

fn probe() {
    let _ = Profile::complete_rotation_round;
}

fn main() {}
