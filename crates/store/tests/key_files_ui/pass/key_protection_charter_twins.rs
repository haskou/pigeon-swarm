// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the `key_protection_*_takes_the_charter` fail probes (ADR 0004 section
//! 13.3): the same imports compile and each of the eleven key file items accepts the key protection
//! charter as its last argument, so a probe fails for the missing charter and not for an unresolved
//! name. The calls are only compiled.
use pigeon_crypto::local_protection::WrappedRootKey;
use pigeon_crypto::local_protection::database_key::DatabaseKey;
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::keystore::{FactorSource, PreparedLocator, RecordedAttempt};
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFile, KeyFiles, Locator, RemoveAnywayConfirmation};

fn an_attempt_is_recorded_created_and_cleaned_up_with_the_charter(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    prepared: PreparedLocator,
    source: &dyn FactorSource,
    key_file: &KeyFile,
    key: &DatabaseKey,
    charter: &KeyProtectionCharter,
) {
    let mut attempt = files.record_attempt(lock, prepared, charter).unwrap();
    let _ = files.create_staging_database_for_attempt(&mut attempt, key, charter);
    let _ = files.create_t1(attempt, key_file, charter);
    let _ = files.clean_up_attempts(lock, source, charter);
}

fn a_remove_anyway_is_confirmed_previewed_and_spent_with_the_charter(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    source: &dyn FactorSource,
    charter: &KeyProtectionCharter,
) {
    let _ = files.remove_anyway_preview(lock, charter);
    let confirmation = RemoveAnywayConfirmation::confirmed_by_the_user(charter);
    let _ = files.remove_anyway(lock, source, confirmation, charter);
}

fn a_key_file_is_written_and_rewritten_with_the_charter(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    key_file: &KeyFile,
    root_key: &WrappedRootKey,
    locator: Option<&Locator>,
    source: &dyn FactorSource,
    rewrap: ExistingRootKeyT1Wrap<'_>,
    charter: &KeyProtectionCharter,
) {
    let _ = files.create(lock, key_file, locator, charter);
    let _ = files.replace_root_key(lock, root_key, charter);
    let _ = files.change_kind(lock, root_key, locator, source, charter);
    let _ = files.change_kind_to_t1(rewrap, charter);
}

fn main() {
    let _ = (
        an_attempt_is_recorded_created_and_cleaned_up_with_the_charter,
        a_remove_anyway_is_confirmed_previewed_and_spent_with_the_charter,
        a_key_file_is_written_and_rewritten_with_the_charter,
    );
    let charter = KeyProtectionCharter::mint();
    let _ = &charter;
}
