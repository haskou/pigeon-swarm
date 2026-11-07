// SPDX-License-Identifier: AGPL-3.0-only
//! One lock mints one promotion at a time: two live promotions of one lock do
//! not compile (card PS-880, escape E4).
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{FileSystem, PlatformFiles};

fn probe(lock: &mut ProfileLock) {
    let first = lock.staging_promotion();
    let second = lock.staging_promotion();
    let _ = PlatformFiles.promote_staging(first);
    let _ = PlatformFiles.promote_staging(second);
}

fn main() {}
