// SPDX-License-Identifier: AGPL-3.0-only
//! A `KeyFileTarget` holds the exclusive borrow of its lock: the lock cannot
//! be dropped while a target of it lives (card PS-865, finding E1).
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{FileSystem, PlatformFiles};

fn probe(mut lock: ProfileLock) {
    let target = lock.database_target();
    drop(lock);
    let _ = PlatformFiles.remove(target);
}

fn main() {}
