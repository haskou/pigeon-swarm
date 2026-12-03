// SPDX-License-Identifier: AGPL-3.0-only
//! The signer of the device key of a profile is crate-private (E0624): the path to
//! the key is closed beyond the SDK (ADR 0028 section 2.5.5).
use pigeon_sdk::Profile;

fn probe(profile: &Profile) {
    let _ = profile.signer();
}

fn main() {}
