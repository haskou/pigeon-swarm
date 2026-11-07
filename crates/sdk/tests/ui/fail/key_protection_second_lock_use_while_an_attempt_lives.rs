// SPDX-License-Identifier: AGPL-3.0-only
//! No other key-file write takes the profile lock while a recorded attempt lives
//! (card PS-959, holder SL-HOLD-PS959-r3 3/8 P4 and 6/8): a T2 `create` or the
//! promotion of the staging database on the lock between the record and
//! `create_t1` does not compile (E0499).
use pigeon_platform::keystore::PreparedLocator;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFile, KeyFiles};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    prepared: PreparedLocator,
    key_file: &KeyFile,
) {
    let attempt = files.record_attempt(lock, prepared).unwrap();
    let _ = files.create(lock, key_file, None);
    let _ = files.promote_staging(lock);
    let _ = files.create_t1(attempt, key_file);
}

fn main() {}
