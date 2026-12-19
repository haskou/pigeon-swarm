// SPDX-License-Identifier: AGPL-3.0-only
//! Negative control for the `key_files_*`, `key_file_target_*`,
//! `profile_lock_*` and `reported_key_file_*` fail probes: the
//! same imports compile, and the permitted shapes are accepted
//! (the rewrites, the creation and the removals given the lock
//! one after the other, targets minted from the lock one at a
//! time, each named by a `SiblingFile`, and handed to each
//! mutator, the role of a target read, and the reported file
//! shown), so the failures cannot be the harness. The kind
//! change takes its `os-keychain` source, the move onto T1 the
//! token of a checked T1 re-wrap, and the removal of a profile
//! its `os-keychain` source, its outcome read.
use pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap;
use pigeon_crypto::local_protection::{UnlockedKind, WrappedRootKey};
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::key_files::{SiblingFile, TargetRole};
use pigeon_platform::keystore::os_keychain_source;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{FileSystem, KeyFile, KeyFiles, Locator, PlatformFiles};

fn probe(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    token: UnlockedKind,
    root_key: &WrappedRootKey,
    locator: &Locator,
    rewrap: ExistingRootKeyT1Wrap<'_>,
    charter: &KeyProtectionCharter,
) -> String {
    let _ = files.remove_other_locators(lock, token);
    let _ = files.change_kind(lock, root_key, Some(locator), &os_keychain_source(charter), charter);
    let _ = files.change_kind_to_t1(rewrap, charter);
    files
        .owner_only_modes(0x01)
        .into_iter()
        .map(|(reported, _owner_only)| reported.to_string())
        .collect()
}

fn create_and_remove(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    key_file: &KeyFile,
    charter: &KeyProtectionCharter,
) {
    let _ = files.create(lock, key_file, None, charter);
    let _ = files.remove_staging(lock);
    let _ = files.promote_staging(lock);
    let _ = files.clear_incomplete_creation(lock);
    let _ = files.remove_profile(lock, &os_keychain_source(charter));
}

fn targets(lock: &mut ProfileLock) -> bool {
    let _ = PlatformFiles.write_atomically(lock.sibling_target(SiblingFile::Staging), b"bytes");
    let _ = PlatformFiles.create_new_atomically(lock.sibling_target(SiblingFile::Locator(1)), b"x");
    let database = lock.database_target();
    let is_database = database.role() == TargetRole::Database;
    let _ = PlatformFiles.remove(database);
    let _ = pigeon_platform::key_files::remove(lock.sibling_target(SiblingFile::StagingJournal));
    is_database
}

fn main() {}
