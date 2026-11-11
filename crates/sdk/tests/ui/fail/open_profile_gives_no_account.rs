// SPDX-License-Identifier: AGPL-3.0-only
//! A profile gives no core account to a dependent: `stored_account` is crate
//! private, `Profile::device_account` is the way (E0624).
use pigeon_sdk::Profile;

fn probe(profile: &Profile) {
    let _ = profile.stored_account();
}

fn main() {}
