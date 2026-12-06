// SPDX-License-Identifier: AGPL-3.0-only
//! The holder of the device key of a profile is crate-private (E0624).
use pigeon_sdk::Profile;

fn probe(profile: &Profile) {
    let _ = profile.signer();
}

fn main() {}
