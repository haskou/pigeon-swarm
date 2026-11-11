// SPDX-License-Identifier: AGPL-3.0-only
//! A `DeviceDrafter` of a front end is given a handle that lends no seed
//! (E0624): it can pass the handle on to the drafter of the SDK, not read it.
use pigeon_sdk::linking::{DeviceDraft, DeviceDrafter, DraftError, ProvisionedSeed};

struct Reads;

impl DeviceDrafter for Reads {
    fn draft(&self, seed: &ProvisionedSeed<'_>) -> Result<Box<dyn DeviceDraft>, DraftError> {
        let _ = seed.seed();
        Err(DraftError)
    }
}

fn main() {}
