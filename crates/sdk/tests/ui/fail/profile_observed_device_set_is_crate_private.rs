// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::observed_device_set` reads the observed list of any account; it is private (E0624).
use pigeon_sdk::Profile;

fn probe() {
    let _ = Profile::observed_device_set;
}

fn main() {}
