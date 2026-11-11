// SPDX-License-Identifier: AGPL-3.0-only
//! A profile makes no core account from seed bytes the caller holds: the
//! method exists only under `cfg(test)` of `pigeon-sdk`, so a dependent sees no
//! such method (E0599).
use pigeon_sdk::Profile;

fn probe(profile: &Profile, seed_bytes: &[u8]) {
    let _ = profile.account(seed_bytes);
}

fn main() {}
