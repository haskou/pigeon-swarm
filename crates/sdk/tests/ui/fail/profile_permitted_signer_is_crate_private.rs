// SPDX-License-Identifier: AGPL-3.0-only
//! The one way to sign with the device key of a profile is crate-private (E0624):
//! no code beyond the SDK holds a permitted signer (ADR 0028 section 2.5.5).
use pigeon_sdk::Profile;

fn probe(profile: &Profile) {
    let _ = profile.permitted_signer();
}

fn main() {}
