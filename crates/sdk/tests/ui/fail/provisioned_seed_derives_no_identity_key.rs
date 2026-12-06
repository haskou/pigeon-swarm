// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a provisioned seed derives no identity key (E0599): it has no
//! such method.
use pigeon_sdk::linking::ProvisionedSeed;

fn probe(seed: &ProvisionedSeed<'_>) {
    let _ = seed.identity();
}

fn main() {}
