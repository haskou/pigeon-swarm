// SPDX-License-Identifier: AGPL-3.0-only
//! The signer of every device-key signature of a profile is crate-private (E0624).
use pigeon_sdk::Profile;

fn probe(profile: &Profile) {
    let _ = profile.permitted_signer();
}

fn main() {}
