// SPDX-License-Identifier: AGPL-3.0-only
//! A `DeviceDrafter` cannot ask for the bare seed in its signature (E0053). The
//! probe names `Seed` on purpose.
use pigeon_crypto::seed::Seed;
use pigeon_sdk::linking::{DeviceDraft, DeviceDrafter, DraftError};

struct AsksForTheSeed;

impl DeviceDrafter for AsksForTheSeed {
    fn draft(&self, seed: &Seed) -> Result<Box<dyn DeviceDraft>, DraftError> {
        let _ = seed;
        Err(DraftError)
    }
}

fn main() {}
