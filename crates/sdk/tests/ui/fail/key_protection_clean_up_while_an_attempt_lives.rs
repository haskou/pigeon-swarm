// SPDX-License-Identifier: AGPL-3.0-only
//! No clean-up of the attempt list runs while a recorded attempt lives (card
//! PS-959, holder SL-HOLD-PS959-r3 3/8 P4): the attempt holds the only `&mut`
//! borrow of the profile lock from its record to `create_t1`, so a clean-up on
//! the same lock in between does not compile (E0499).
use pigeon_platform::keystore::{FactorSource, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFile, KeyFiles};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    prepared: PreparedLocator,
    source: &dyn FactorSource,
    key_file: &KeyFile,
) {
    let attempt = files.record_attempt(lock, prepared).unwrap();
    let _ = files.clean_up_attempts(lock, source);
    let _ = files.create_t1(attempt, key_file);
}

fn main() {}
