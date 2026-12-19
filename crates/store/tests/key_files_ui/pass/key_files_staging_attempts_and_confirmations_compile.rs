// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the `staging_promotion_*`, `key_protection_*_while_an_attempt_lives` and
//! `remove_anyway_confirmation_*` fail probes: the same imports compile, and the permitted shapes
//! are accepted (a promotion taken from the lock, handed on and spent, one after the other; an
//! attempt recorded, created and cleaned up one after the other, each under its own borrow of the
//! lock; a confirmation made where the user confirmed and spent by one call), so the failures
//! cannot be the harness.
use pigeon_platform::key_files::StagingPromotion;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{FactorSource, PreparedLocator};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{
    FileSystem, KeyFile, KeyFiles, PlatformFiles, RemoveAnywayConfirmation,
};

fn promote_one_at_a_time(lock: &mut ProfileLock) {
    let first: StagingPromotion<'_> = lock.staging_promotion();
    let _ = PlatformFiles.promote_staging(first);
    let second = lock.staging_promotion();
    let _ = PlatformFiles.promote_staging(second);
}

fn attempt_then_create_then_clean_up(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    prepared: PreparedLocator,
    source: &dyn FactorSource,
    key_file: &KeyFile,
    charter: &KeyProtectionCharter,
) {
    let attempt = files.record_attempt(lock, prepared, charter).unwrap();
    let _ = files.create_t1(attempt, key_file, charter);
    let _ = files.clean_up_attempts(lock, source, charter);
    let _ = files.create(lock, key_file, None, charter);
    let _ = files.promote_staging(lock);
}

fn one_confirmation_one_call(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    source: &dyn FactorSource,
    charter: &KeyProtectionCharter,
) {
    let confirmation = RemoveAnywayConfirmation::confirmed_by_the_user(charter);
    let _ = files.remove_anyway(lock, source, confirmation, charter);
}

fn main() {}
