// SPDX-License-Identifier: AGPL-3.0-only
//! A `StagingPromotion` is not `Clone`:
//! one promotion serves one rename.
use pigeon_platform::profile_lock::ProfileLock;

fn probe(lock: &mut ProfileLock) {
    let promotion = lock.staging_promotion();
    let _ = promotion.clone();
}

fn main() {}
