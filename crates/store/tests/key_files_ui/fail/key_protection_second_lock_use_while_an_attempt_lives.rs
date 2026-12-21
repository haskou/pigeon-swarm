// SPDX-License-Identifier: AGPL-3.0-only
//! No other key-file write takes the profile lock while
//! a recorded attempt lives: a T2 `create` or the
//! promotion of the staging database on the lock between
//! the record and `create_t1` does not compile (E0499).
use pigeon_platform::keystore::PreparedLocator;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFile, KeyFiles};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    prepared: PreparedLocator,
    key_file: &KeyFile,
    charter: &KeyProtectionCharter,
) {
    let attempt = files.record_attempt(lock, prepared, charter).unwrap();
    let _ = files.create(lock, key_file, None, charter);
    let _ = files.promote_staging(lock);
    let _ = files.create_t1(attempt, key_file, charter);
}

fn main() {}
