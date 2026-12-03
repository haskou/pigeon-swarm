// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::received_grants` hands out write grants; it is private (E0624).
use pigeon_sdk::Profile;

fn probe() {
    let _ = Profile::received_grants;
}

fn main() {}
