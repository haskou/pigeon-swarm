// SPDX-License-Identifier: AGPL-3.0-only
//! `ProvisionedSeed::new` takes a seed; it is private (E0624).
use pigeon_sdk::linking::ProvisionedSeed;

fn probe() {
    let _ = ProvisionedSeed::new;
}

fn main() {}
