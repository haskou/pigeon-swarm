// SPDX-License-Identifier: AGPL-3.0-only
//! The handle of a provisioned seed has no `Debug` (E0277).
use pigeon_sdk::linking::ProvisionedSeed;

fn probe(seed: &ProvisionedSeed<'_>) -> String {
    format!("{seed:?}")
}

fn main() {}
