// SPDX-License-Identifier: AGPL-3.0-only
//! A `StagingPromotion` gives no path back outside the platform: its
//! `into_paths` is crate-private (card PS-880, escape E5).
use pigeon_platform::profile_lock::ProfileLock;

fn probe(lock: &mut ProfileLock) {
    let _ = lock.staging_promotion().into_paths();
}

fn main() {}
