// SPDX-License-Identifier: AGPL-3.0-only
//! The profile lock cannot be released while a recorded attempt lives (card
//! PS-959, holder SL-HOLD-PS959-r3 6/8): dropping the `ProfileLock` between the
//! record and `create_t1` does not compile (E0505), so no second process can
//! take the path while the T1 files are written.
use pigeon_platform::keystore::PreparedLocator;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFile, KeyFiles};

fn probe(files: &KeyFiles<'_>, mut lock: ProfileLock, prepared: PreparedLocator, key_file: &KeyFile) {
    let attempt = files.record_attempt(&mut lock, prepared).unwrap();
    drop(lock);
    let _ = files.create_t1(attempt, key_file);
}

fn main() {}
