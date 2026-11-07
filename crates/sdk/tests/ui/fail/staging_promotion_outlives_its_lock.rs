// SPDX-License-Identifier: AGPL-3.0-only
//! A `StagingPromotion` holds the exclusive borrow of its lock: the lock
//! cannot be dropped while a promotion of it lives (card PS-880, escape E4).
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{FileSystem, PlatformFiles};

fn probe(mut lock: ProfileLock) {
    let promotion = lock.staging_promotion();
    drop(lock);
    let _ = PlatformFiles.promote_staging(promotion);
}

fn main() {}
