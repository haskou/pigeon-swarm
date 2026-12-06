// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a provisioned seed is not `Clone` (E0599).
use pigeon_sdk::linking::ProvisionedSeed;

fn probe(seed: ProvisionedSeed<'_>) -> (ProvisionedSeed<'_>, ProvisionedSeed<'_>) {
    (seed.clone(), seed)
}

fn main() {}
