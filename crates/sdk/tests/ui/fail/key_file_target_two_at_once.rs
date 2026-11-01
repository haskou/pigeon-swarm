// SPDX-License-Identifier: AGPL-3.0-only
//! One lock mints one target at a time: two live targets of one lock do not
//! compile (card PS-865, finding E1).
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{FileSystem, PlatformFiles};

fn probe(lock: &mut ProfileLock) {
    let database = lock.database_target();
    let journal = lock.database_target();
    let _ = PlatformFiles.remove(database);
    let _ = PlatformFiles.remove(journal);
}

fn main() {}
