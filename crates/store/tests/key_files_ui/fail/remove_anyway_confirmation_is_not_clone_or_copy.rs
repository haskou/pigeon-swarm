// SPDX-License-Identifier: AGPL-3.0-only
//! One confirmation of the user serves one remove-anyway: a
//! `RemoveAnywayConfirmation` has no `Clone` (only the reference is cloned, E0308),
//! and a second call with the same one uses a moved value (E0382), so it is not
//! `Copy` either (spec section 3.15.7, Remove anyway).
use pigeon_platform::keystore::FactorSource;
use pigeon_key_protection_charter::KeyProtectionCharter;
use pigeon_platform::profile_lock::ProfileLock;
use pigeon_store::key_files::{KeyFiles, RemoveAnywayConfirmation};

fn cloned(confirmation: &RemoveAnywayConfirmation) -> RemoveAnywayConfirmation {
    confirmation.clone()
}

fn spent_twice(
    files: &KeyFiles<'_>,
    lock: &mut ProfileLock,
    source: &dyn FactorSource,
    confirmation: RemoveAnywayConfirmation,
    charter: &KeyProtectionCharter,
) {
    let _ = files.remove_anyway(lock, source, confirmation, charter);
    let _ = files.remove_anyway(lock, source, confirmation, charter);
}

fn main() {}
