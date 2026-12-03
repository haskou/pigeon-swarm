// SPDX-License-Identifier: AGPL-3.0-only
//! The device signer of a profile is crate-private (E0624): code outside the
//! SDK cannot reach the device signing key, so it cannot sign without a
//! `SendPermit` (ADR 0027 section 2.4).
use pigeon_sdk::Profile;

fn probe(profile: &Profile) {
    let _ = profile.signer();
}

fn main() {}
